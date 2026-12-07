using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Security;
using TenantSecurity.Api.Telemetry;

namespace TenantSecurity.Api.Endpoints;

public static class CredentialEndpoints
{
    public static void MapCredentialEndpoints(this IEndpointRouteBuilder app)
    {
        var orgCreds = app.MapGroup("/api/orgs/{orgId}/credentials")
            .RequireAuthorization()
            .WithTags("Credential Rotation");

        orgCreds.MapGet("", async (
            string orgId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (_, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgCredentials, PolicyScopes.Read, ct);
            if (failure is not null) return failure;

            var creds = await db.OrganizationCredentials
                .AsNoTracking()
                .Where(c => c.OrganizationId == orgId)
                .OrderByDescending(c => c.Version)
                .Select(c => new CredentialMetadataDto(
                    c.Id, c.OrganizationId, c.KeyId, c.KeyPrefix, c.Version,
                    c.IsActive, c.CreatedBy, c.CreatedAtUtc, c.RevokedAtUtc, c.RevokedBy))
                .ToListAsync(ct);

            return Results.Ok(creds);
        });

        orgCreds.MapPost("/rotate", async (
            string orgId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgCredentials, PolicyScopes.Rotate, ct);
            if (failure is not null) return failure;

            var now = DateTimeOffset.UtcNow;
            var activeCredentials = await db.OrganizationCredentials
                .Where(c => c.OrganizationId == orgId && c.IsActive)
                .ToListAsync(ct);

            var maxVersion = await db.OrganizationCredentials
                .Where(c => c.OrganizationId == orgId)
                .Select(c => (int?)c.Version)
                .MaxAsync(ct) ?? 0;

            foreach (var oldCred in activeCredentials)
            {
                oldCred.IsActive = false;
                oldCred.RevokedAtUtc = now;
                oldCred.RevokedBy = context!.Username;
            }

            var generated = CredentialHashing.GenerateSecret(orgId);
            var nextCred = new OrganizationCredential
            {
                OrganizationId = orgId,
                KeyId = generated.KeyId,
                KeyPrefix = generated.KeyPrefix,
                SecretHash = generated.SecretHash,
                Version = maxVersion + 1,
                IsActive = true,
                CreatedBy = context!.Username,
                CreatedAtUtc = now
            };

            db.OrganizationCredentials.Add(nextCred);
            await db.SaveChangesAsync(ct);

            SecurityTelemetry.CredentialsRotatedTotal.Add(1,
                new KeyValuePair<string, object?>("tenant.id", orgId));

            await authz.RecordAuditAsync(
                orgId,
                context.Username,
                context.Role.ToString(),
                "CREDENTIAL_ROTATED",
                PolicyResources.OrgCredentials,
                PolicyScopes.Rotate,
                "Allow",
                $"Rotated API credential to v{nextCred.Version} (keyId={nextCred.KeyId}); revoked {activeCredentials.Count} previous secret(s).",
                ct);

            return Results.Ok(new RotateCredentialResponse(
                nextCred.KeyId,
                nextCred.KeyPrefix,
                nextCred.Version,
                generated.PlaintextSecret,
                nextCred.CreatedAtUtc,
                activeCredentials.Count));
        });

        app.MapPost("/api/integrations/verify-key", async (
            HttpRequest httpRequest,
            VerifyIntegrationKeyRequest? body,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var rawKey = httpRequest.Headers["X-Org-Api-Key"].FirstOrDefault() ?? body?.ApiKey;
            if (string.IsNullOrWhiteSpace(rawKey))
            {
                return Results.Unauthorized();
            }

            var prefix = rawKey.Split('.', 2)[0];
            var candidate = await db.OrganizationCredentials
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.KeyPrefix == prefix, ct);

            if (candidate is null)
            {
                return Results.Unauthorized();
            }

            if (!candidate.IsActive)
            {
                await authz.RecordAuditAsync(
                    candidate.OrganizationId,
                    $"api-key:{candidate.KeyId}",
                    "Integration",
                    "CREDENTIAL_REJECTED_REVOKED",
                    PolicyResources.OrgCredentials,
                    "verify",
                    "Deny",
                    $"Rejected revoked API credential v{candidate.Version} (keyId={candidate.KeyId}).",
                    ct);
                return Results.Json(
                    new { valid = false, error = "credential_revoked", keyId = candidate.KeyId },
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            if (!CredentialHashing.VerifySecret(rawKey, candidate.SecretHash))
            {
                await authz.RecordAuditAsync(
                    candidate.OrganizationId,
                    $"api-key:{candidate.KeyId}",
                    "Integration",
                    "CREDENTIAL_REJECTED_INVALID_SECRET",
                    PolicyResources.OrgCredentials,
                    "verify",
                    "Deny",
                    $"Rejected API key with invalid secret for keyId={candidate.KeyId}.",
                    ct);
                return Results.Unauthorized();
            }

            return Results.Ok(new VerifyIntegrationKeyResponse(
                true,
                candidate.OrganizationId,
                candidate.KeyId,
                candidate.Version));
        })
        .AllowAnonymous()
        .WithTags("Credential Rotation");
    }
}
