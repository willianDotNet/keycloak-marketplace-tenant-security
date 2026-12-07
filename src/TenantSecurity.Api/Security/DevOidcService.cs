using System.Collections.Concurrent;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Telemetry;

namespace TenantSecurity.Api.Security;

public sealed record PendingAuthorizationCode(
    string Code,
    string ClientId,
    string RedirectUri,
    string CodeChallenge,
    string CodeChallengeMethod,
    string Username,
    string OrganizationId,
    string Scope,
    DateTimeOffset ExpiresAtUtc);

public sealed record AuthorizeResult(
    bool Succeeded,
    string? Code,
    string? State,
    string? Error,
    string? ErrorDescription);

public sealed record TokenExchangeResult(
    bool Succeeded,
    TokenExchangeResponse? Response,
    string? Error,
    string? ErrorDescription);

public sealed class DevOidcKeyRing
{
    public RSA Rsa { get; }
    public RsaSecurityKey SigningKey { get; }
    public SigningCredentials SigningCredentials { get; }
    public string KeyId { get; } = "vitrine-dev-rsa-1";

    public DevOidcKeyRing()
    {
        Rsa = RSA.Create(2048);
        SigningKey = new RsaSecurityKey(Rsa) { KeyId = KeyId };
        SigningCredentials = new SigningCredentials(SigningKey, SecurityAlgorithms.RsaSha256);
    }

    public object ExportJwks()
    {
        var parameters = Rsa.ExportParameters(false);
        return new
        {
            keys = new[]
            {
                new
                {
                    kty = "RSA",
                    use = "sig",
                    alg = "RS256",
                    kid = KeyId,
                    n = CredentialHashing.Base64UrlEncode(parameters.Modulus!),
                    e = CredentialHashing.Base64UrlEncode(parameters.Exponent!)
                }
            }
        };
    }
}

public sealed class DevOidcService(
    AppDbContext db,
    DevOidcKeyRing keyRing,
    IOptions<AuthOptions> authOptions,
    ITenantAuthorizationService authzService)
{
    private static readonly ConcurrentDictionary<string, PendingAuthorizationCode> PendingCodes = new();
    private static readonly HashSet<string> AllowedClientIds = new(StringComparer.Ordinal) { "vitrine-plural-web" };

    public async Task<AuthorizeResult> CreateAuthorizationCodeAsync(
        string clientId,
        string redirectUri,
        string responseType,
        string codeChallenge,
        string codeChallengeMethod,
        string username,
        string scope,
        string? state,
        CancellationToken cancellationToken = default)
    {
        using var activity = SecurityTelemetry.ActivitySource.StartActivity("auth.pkce.authorize");
        activity?.SetTag("oidc.client_id", clientId);
        activity?.SetTag("oidc.username", username);

        if (!AllowedClientIds.Contains(clientId))
        {
            return new AuthorizeResult(false, null, state, "unauthorized_client", $"Unknown client_id '{clientId}'.");
        }

        if (!string.Equals(responseType, "code", StringComparison.Ordinal))
        {
            return new AuthorizeResult(false, null, state, "unsupported_response_type", "Only response_type=code is supported.");
        }

        if (string.IsNullOrWhiteSpace(redirectUri) || !Uri.TryCreate(redirectUri, UriKind.Absolute, out _))
        {
            return new AuthorizeResult(false, null, state, "invalid_request", "Valid absolute redirect_uri is required.");
        }

        if (!string.Equals(codeChallengeMethod, "S256", StringComparison.Ordinal))
        {
            return new AuthorizeResult(false, null, state, "invalid_request", "PKCE requires code_challenge_method=S256.");
        }

        if (string.IsNullOrWhiteSpace(codeChallenge) || codeChallenge.Length < 43 || codeChallenge.Length > 128)
        {
            return new AuthorizeResult(false, null, state, "invalid_request", "Invalid PKCE code_challenge length.");
        }

        var member = await db.OrganizationMembers
            .AsNoTracking()
            .FirstOrDefaultAsync(m => m.Username == username && m.IsActive, cancellationToken);

        if (member is null)
        {
            return new AuthorizeResult(false, null, state, "access_denied", $"Active user '{username}' was not found.");
        }

        var code = CredentialHashing.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
        PendingCodes[code] = new PendingAuthorizationCode(
            code,
            clientId,
            redirectUri,
            codeChallenge,
            codeChallengeMethod,
            member.Username,
            member.OrganizationId,
            string.IsNullOrWhiteSpace(scope) ? "openid profile email organization" : scope,
            DateTimeOffset.UtcNow.AddMinutes(5));

        activity?.SetTag("tenant.id", member.OrganizationId);
        return new AuthorizeResult(true, code, state, null, null);
    }

    public async Task<TokenExchangeResult> ExchangeCodeForTokensAsync(
        TokenExchangeRequest request,
        CancellationToken cancellationToken = default)
    {
        using var activity = SecurityTelemetry.ActivitySource.StartActivity("auth.pkce.exchange");
        activity?.SetTag("oidc.client_id", request.ClientId);

        if (!string.Equals(request.GrantType, "authorization_code", StringComparison.Ordinal))
        {
            SecurityTelemetry.PkceExchangesTotal.Add(1, new KeyValuePair<string, object?>("outcome", "unsupported_grant"));
            return new TokenExchangeResult(false, null, "unsupported_grant_type", "Only authorization_code grant is supported.");
        }

        if (string.IsNullOrWhiteSpace(request.Code) || !PendingCodes.TryRemove(request.Code, out var pending))
        {
            SecurityTelemetry.PkceExchangesTotal.Add(1, new KeyValuePair<string, object?>("outcome", "invalid_or_replayed_code"));
            return new TokenExchangeResult(false, null, "invalid_grant", "Authorization code is invalid, expired, or already used.");
        }

        if (pending.ExpiresAtUtc < DateTimeOffset.UtcNow)
        {
            SecurityTelemetry.PkceExchangesTotal.Add(1, new KeyValuePair<string, object?>("outcome", "expired"));
            return new TokenExchangeResult(false, null, "invalid_grant", "Authorization code expired.");
        }

        if (!string.Equals(pending.ClientId, request.ClientId, StringComparison.Ordinal) ||
            !string.Equals(pending.RedirectUri, request.RedirectUri, StringComparison.Ordinal))
        {
            SecurityTelemetry.PkceExchangesTotal.Add(1, new KeyValuePair<string, object?>("outcome", "client_or_redirect_mismatch"));
            return new TokenExchangeResult(false, null, "invalid_grant", "client_id or redirect_uri does not match authorization request.");
        }

        if (!VerifyS256CodeVerifier(request.CodeVerifier, pending.CodeChallenge))
        {
            SecurityTelemetry.PkceExchangesTotal.Add(1, new KeyValuePair<string, object?>("outcome", "pkce_mismatch"));
            await authzService.RecordAuditAsync(
                pending.OrganizationId,
                pending.Username,
                "unknown",
                "PKCE_VERIFICATION_FAILED",
                "oidc-token",
                "exchange",
                "Deny",
                "PKCE S256 code_verifier did not match stored code_challenge.",
                cancellationToken);
            return new TokenExchangeResult(false, null, "invalid_grant", "PKCE code_verifier validation failed (S256 mismatch).");
        }

        var member = await db.OrganizationMembers
            .AsNoTracking()
            .FirstOrDefaultAsync(
                m => m.Username == pending.Username && m.OrganizationId == pending.OrganizationId && m.IsActive,
                cancellationToken);

        if (member is null)
        {
            return new TokenExchangeResult(false, null, "access_denied", "Organization membership is no longer active.");
        }

        var (accessToken, idToken, permissions) = IssueJwtPair(member, pending.Scope);

        SecurityTelemetry.PkceExchangesTotal.Add(1,
            new KeyValuePair<string, object?>("outcome", "success"),
            new KeyValuePair<string, object?>("tenant.id", member.OrganizationId));

        await authzService.RecordAuditAsync(
            member.OrganizationId,
            member.Username,
            member.Role.ToString(),
            "PKCE_LOGIN_SUCCEEDED",
            "oidc-token",
            "exchange",
            "Allow",
            $"Issued OIDC JWT via Authorization Code + PKCE (S256) for '{member.OrganizationId}'.",
            cancellationToken);

        return new TokenExchangeResult(
            true,
            new TokenExchangeResponse(
                accessToken,
                idToken,
                "Bearer",
                900,
                pending.Scope,
                member.OrganizationId,
                member.Role.ToString(),
                permissions),
            null,
            null);
    }

    private (string AccessToken, string IdToken, IReadOnlyList<string> Permissions) IssueJwtPair(
        OrganizationMember member,
        string scope)
    {
        var now = DateTime.UtcNow;
        var permissions = KeycloakPolicyCatalog.GetPermissionsForRole(member.Role);
        var rptPermissions = KeycloakPolicyCatalog.GetKeycloakAuthorizationPermissions(member.Role);

        var organizationsClaim = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            [member.OrganizationId] = new
            {
                roles = new[] { member.Role.ToString() }
            }
        });

        var authorizationClaim = JsonSerializer.Serialize(new
        {
            permissions = rptPermissions
        });

        var accessClaims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, member.Id.ToString()),
            new("preferred_username", member.Username),
            new(JwtRegisteredClaimNames.Email, member.Email),
            new("name", member.DisplayName),
            new("azp", "vitrine-plural-web"),
            new("scope", scope),
            new("organizations", organizationsClaim, JsonClaimValueTypes.Json),
            new("authorization", authorizationClaim, JsonClaimValueTypes.Json),
            new("org_role", member.Role.ToString())
        };

        var handler = new JwtSecurityTokenHandler();
        var accessJwt = new JwtSecurityToken(
            issuer: authOptions.Value.DevIssuer,
            audience: authOptions.Value.Audience,
            claims: accessClaims,
            notBefore: now,
            expires: now.AddMinutes(15),
            signingCredentials: keyRing.SigningCredentials);

        var idClaims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, member.Id.ToString()),
            new("preferred_username", member.Username),
            new(JwtRegisteredClaimNames.Email, member.Email),
            new("name", member.DisplayName),
            new("organizations", organizationsClaim, JsonClaimValueTypes.Json)
        };

        var idJwt = new JwtSecurityToken(
            issuer: authOptions.Value.DevIssuer,
            audience: "vitrine-plural-web",
            claims: idClaims,
            notBefore: now,
            expires: now.AddMinutes(15),
            signingCredentials: keyRing.SigningCredentials);

        return (handler.WriteToken(accessJwt), handler.WriteToken(idJwt), permissions);
    }

    public static bool VerifyS256CodeVerifier(string codeVerifier, string expectedCodeChallenge)
    {
        if (string.IsNullOrWhiteSpace(codeVerifier) || codeVerifier.Length < 43 || codeVerifier.Length > 128)
        {
            return false;
        }

        var hash = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        var computedChallenge = CredentialHashing.Base64UrlEncode(hash);

        var a = Encoding.ASCII.GetBytes(computedChallenge);
        var b = Encoding.ASCII.GetBytes(expectedCodeChallenge);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }
}
