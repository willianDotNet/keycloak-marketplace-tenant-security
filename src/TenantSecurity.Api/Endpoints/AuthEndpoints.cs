using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Security;

namespace TenantSecurity.Api.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/.well-known/openid-configuration", (HttpContext ctx, IOptions<AuthOptions> options) =>
        {
            if (!options.Value.EnableDevOidc)
            {
                return Results.NotFound();
            }

            var baseUrl = $"{ctx.Request.Scheme}://{ctx.Request.Host}";
            return Results.Ok(new
            {
                issuer = options.Value.DevIssuer,
                authorization_endpoint = $"{baseUrl}/api/auth/authorize",
                token_endpoint = $"{baseUrl}/api/auth/token",
                jwks_uri = $"{baseUrl}/.well-known/jwks.json",
                response_types_supported = new[] { "code" },
                subject_types_supported = new[] { "public" },
                id_token_signing_alg_values_supported = new[] { "RS256" },
                code_challenge_methods_supported = new[] { "S256" }
            });
        })
        .AllowAnonymous()
        .WithTags("OIDC Discovery");

        app.MapGet("/.well-known/jwks.json", (DevOidcKeyRing keyRing, IOptions<AuthOptions> options) =>
        {
            if (!options.Value.EnableDevOidc)
            {
                return Results.NotFound();
            }

            return Results.Ok(keyRing.ExportJwks());
        })
        .AllowAnonymous()
        .WithTags("OIDC Discovery");

        var auth = app.MapGroup("/api/auth").WithTags("Auth (PKCE)");

        auth.MapGet("/personas", async (AppDbContext db, IOptions<AuthOptions> options, CancellationToken ct) =>
        {
            if (!options.Value.EnableDevOidc)
            {
                return Results.NotFound(new { message = "Dev OIDC endpoint disabled in production mode." });
            }

            var orgs = await db.Organizations.AsNoTracking()
                .ToDictionaryAsync(o => o.Id, o => o.DisplayName, ct);

            var members = await db.OrganizationMembers.AsNoTracking()
                .Where(m => m.IsActive)
                .OrderBy(m => m.OrganizationId)
                .ThenByDescending(m => m.Role)
                .ToListAsync(ct);

            var personas = members.Select(m => new PersonaDto(
                m.Username,
                m.DisplayName,
                m.Email,
                m.OrganizationId,
                orgs.GetValueOrDefault(m.OrganizationId, m.OrganizationId),
                m.Role,
                KeycloakPolicyCatalog.GetPermissionsForRole(m.Role)));

            return Results.Ok(personas);
        }).AllowAnonymous();

        auth.MapGet("/authorize", async (
            [FromQuery(Name = "client_id")] string? clientId,
            [FromQuery(Name = "redirect_uri")] string? redirectUri,
            [FromQuery(Name = "response_type")] string? responseType,
            [FromQuery(Name = "code_challenge")] string? codeChallenge,
            [FromQuery(Name = "code_challenge_method")] string? codeChallengeMethod,
            [FromQuery(Name = "persona")] string? persona,
            [FromQuery(Name = "username")] string? username,
            [FromQuery(Name = "scope")] string? scope,
            [FromQuery(Name = "state")] string? state,
            [FromQuery(Name = "mode")] string? mode,
            DevOidcService oidc,
            IOptions<AuthOptions> options,
            CancellationToken ct) =>
        {
            if (!options.Value.EnableDevOidc)
            {
                return Results.NotFound(new { error = "dev_oidc_disabled" });
            }

            var targetUser = !string.IsNullOrWhiteSpace(username) ? username : persona ?? string.Empty;
            var result = await oidc.CreateAuthorizationCodeAsync(
                clientId ?? string.Empty,
                redirectUri ?? string.Empty,
                responseType ?? string.Empty,
                codeChallenge ?? string.Empty,
                codeChallengeMethod ?? string.Empty,
                targetUser,
                scope ?? "openid profile email organization",
                state,
                ct);

            if (!result.Succeeded)
            {
                return Results.BadRequest(new
                {
                    error = result.Error,
                    error_description = result.ErrorDescription
                });
            }

            if (string.Equals(mode, "json", StringComparison.OrdinalIgnoreCase))
            {
                return Results.Ok(new
                {
                    code = result.Code,
                    state = result.State,
                    redirectUri
                });
            }

            var separator = redirectUri!.Contains('?') ? "&" : "?";
            var location = $"{redirectUri}{separator}code={Uri.EscapeDataString(result.Code!)}";
            if (!string.IsNullOrWhiteSpace(result.State))
            {
                location += $"&state={Uri.EscapeDataString(result.State)}";
            }

            return Results.Redirect(location);
        }).AllowAnonymous();

        auth.MapPost("/token", async (
            HttpRequest httpRequest,
            DevOidcService oidc,
            IOptions<AuthOptions> options,
            CancellationToken ct) =>
        {
            if (!options.Value.EnableDevOidc)
            {
                return Results.NotFound(new { error = "dev_oidc_disabled" });
            }

            TokenExchangeRequest? exchangeRequest;
            if (httpRequest.HasFormContentType)
            {
                var form = await httpRequest.ReadFormAsync(ct);
                exchangeRequest = new TokenExchangeRequest(
                    form["grant_type"].ToString(),
                    form["code"].ToString(),
                    form["redirect_uri"].ToString(),
                    form["client_id"].ToString(),
                    form["code_verifier"].ToString());
            }
            else
            {
                exchangeRequest = await httpRequest.ReadFromJsonAsync<TokenExchangeRequest>(ct);
            }

            if (exchangeRequest is null)
            {
                return Results.BadRequest(new { error = "invalid_request", error_description = "Missing token payload." });
            }

            var result = await oidc.ExchangeCodeForTokensAsync(exchangeRequest, ct);
            if (!result.Succeeded || result.Response is null)
            {
                return Results.BadRequest(new
                {
                    error = result.Error,
                    error_description = result.ErrorDescription
                });
            }

            return Results.Ok(result.Response);
        }).AllowAnonymous();
    }
}
