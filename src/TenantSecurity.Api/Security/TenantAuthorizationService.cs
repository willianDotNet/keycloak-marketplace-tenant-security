using System.Diagnostics;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Telemetry;

namespace TenantSecurity.Api.Security;

public sealed record TenantAccessContext(
    string Username,
    string OrganizationId,
    TenantRole Role,
    IReadOnlyCollection<string> Permissions);

public sealed record AuthorizationDecision(
    bool Allowed,
    TenantAccessContext? Context,
    string Reason)
{
    public static AuthorizationDecision Allow(TenantAccessContext context) =>
        new(true, context, "Allowed by tenant & resource/scope policy.");

    public static AuthorizationDecision Deny(string reason) =>
        new(false, null, reason);
}

public interface ITenantAuthorizationService
{
    Task<AuthorizationDecision> EvaluateAsync(
        ClaimsPrincipal user,
        string targetOrganizationId,
        string resource,
        string scope,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<string>> ResolveUserOrganizationsAsync(
        ClaimsPrincipal user,
        CancellationToken cancellationToken = default);

    Task RecordAuditAsync(
        string organizationId,
        string actorUsername,
        string actorRole,
        string action,
        string resource,
        string scope,
        string decision,
        string reason,
        CancellationToken cancellationToken = default);
}

public sealed class TenantAuthorizationService(
    AppDbContext db,
    IOptions<AuthOptions> authOptions) : ITenantAuthorizationService
{
    public async Task<AuthorizationDecision> EvaluateAsync(
        ClaimsPrincipal user,
        string targetOrganizationId,
        string resource,
        string scope,
        CancellationToken cancellationToken = default)
    {
        using var activity = SecurityTelemetry.ActivitySource.StartActivity("authz.evaluate");
        activity?.SetTag("tenant.id", targetOrganizationId);
        activity?.SetTag("authz.resource", resource);
        activity?.SetTag("authz.scope", scope);

        if (user.Identity?.IsAuthenticated != true)
        {
            return AuthorizationDecision.Deny("Unauthenticated principal.");
        }

        var username = ExtractUsername(user);
        if (string.IsNullOrWhiteSpace(username))
        {
            return AuthorizationDecision.Deny("Token missing preferred_username/sub claim.");
        }

        activity?.SetTag("user.name", username);

        var orgExists = await db.Organizations
            .AsNoTracking()
            .AnyAsync(o => o.Id == targetOrganizationId, cancellationToken);

        if (!orgExists)
        {
            await RecordAuditAsync(
                targetOrganizationId,
                username,
                "unknown",
                "TENANT_NOT_FOUND",
                resource,
                scope,
                "Deny",
                $"Organization '{targetOrganizationId}' does not exist.",
                cancellationToken);
            RecordDecisionMetric(targetOrganizationId, resource, scope, "deny");
            return AuthorizationDecision.Deny($"Organization '{targetOrganizationId}' was not found.");
        }

        // 1. Validate tenant membership via both JWT organization claims and live DB membership.
        var claimedOrgs = ExtractClaimedOrganizations(user);
        var dbMembership = await db.OrganizationMembers
            .AsNoTracking()
            .FirstOrDefaultAsync(
                m => m.OrganizationId == targetOrganizationId &&
                     m.Username == username &&
                     m.IsActive,
                cancellationToken);

        var belongsToTargetInToken = claimedOrgs.Count == 0 || claimedOrgs.Contains(targetOrganizationId, StringComparer.OrdinalIgnoreCase);

        if (dbMembership is null || !belongsToTargetInToken)
        {
            SecurityTelemetry.IdorAttemptsTotal.Add(1,
                new KeyValuePair<string, object?>("target_tenant", targetOrganizationId),
                new KeyValuePair<string, object?>("resource", resource));
            RecordDecisionMetric(targetOrganizationId, resource, scope, "deny_idor");
            activity?.SetTag("authz.decision", "deny_idor");

            var reason = $"Cross-tenant IDOR blocked: '{username}' is not an active member of '{targetOrganizationId}'.";
            await RecordAuditAsync(
                targetOrganizationId,
                username,
                "outsider",
                "IDOR_CROSS_TENANT_ATTEMPT",
                resource,
                scope,
                "Deny",
                reason,
                cancellationToken);

            return AuthorizationDecision.Deny(reason);
        }

        var effectiveRole = dbMembership.Role;
        activity?.SetTag("user.role", effectiveRole.ToString());

        // 2. Evaluate Keycloak Authorization Services RPT permissions if present, otherwise policy catalog.
        var rptPermissions = ExtractRptPermissions(user);
        bool allowed;
        if (authOptions.Value.UseRptPermissionsIfPresent && rptPermissions.Count > 0)
        {
            allowed = rptPermissions.Contains($"{resource}:{scope}", StringComparer.OrdinalIgnoreCase)
                      && KeycloakPolicyCatalog.IsRoleAllowed(effectiveRole, resource, scope);
        }
        else
        {
            allowed = KeycloakPolicyCatalog.IsRoleAllowed(effectiveRole, resource, scope);
        }

        if (!allowed)
        {
            RecordDecisionMetric(targetOrganizationId, resource, scope, "deny_policy");
            activity?.SetTag("authz.decision", "deny_policy");

            var reason = $"Role '{effectiveRole}' in '{targetOrganizationId}' lacks '{resource}:{scope}' permission.";
            await RecordAuditAsync(
                targetOrganizationId,
                username,
                effectiveRole.ToString(),
                "POLICY_DENIED",
                resource,
                scope,
                "Deny",
                reason,
                cancellationToken);

            return AuthorizationDecision.Deny(reason);
        }

        RecordDecisionMetric(targetOrganizationId, resource, scope, "allow");
        activity?.SetTag("authz.decision", "allow");

        var context = new TenantAccessContext(
            username,
            targetOrganizationId,
            effectiveRole,
            KeycloakPolicyCatalog.GetPermissionsForRole(effectiveRole));

        return AuthorizationDecision.Allow(context);
    }

    public async Task<IReadOnlyList<string>> ResolveUserOrganizationsAsync(
        ClaimsPrincipal user,
        CancellationToken cancellationToken = default)
    {
        var username = ExtractUsername(user);
        if (string.IsNullOrWhiteSpace(username))
        {
            return [];
        }

        var dbOrgs = await db.OrganizationMembers
            .AsNoTracking()
            .Where(m => m.Username == username && m.IsActive)
            .Select(m => m.OrganizationId)
            .Distinct()
            .ToListAsync(cancellationToken);

        return dbOrgs;
    }

    public async Task RecordAuditAsync(
        string organizationId,
        string actorUsername,
        string actorRole,
        string action,
        string resource,
        string scope,
        string decision,
        string reason,
        CancellationToken cancellationToken = default)
    {
        db.SecurityAuditLogs.Add(new SecurityAuditLog
        {
            OrganizationId = organizationId,
            ActorUsername = actorUsername,
            ActorRole = actorRole,
            Action = action,
            Resource = resource,
            Scope = scope,
            Decision = decision,
            Reason = reason,
            TraceId = Activity.Current?.TraceId.ToString() ?? Guid.NewGuid().ToString("N")[..16],
            OccurredAtUtc = DateTimeOffset.UtcNow
        });
        await db.SaveChangesAsync(cancellationToken);
    }

    public static string ExtractUsername(ClaimsPrincipal user) =>
        user.FindFirstValue("preferred_username")
        ?? user.FindFirstValue(ClaimTypes.Name)
        ?? user.FindFirstValue("sub")
        ?? string.Empty;

    private static HashSet<string> ExtractClaimedOrganizations(ClaimsPrincipal user)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var claim in user.FindAll("organizations"))
        {
            ParseOrgClaimValue(claim.Value, result);
        }

        foreach (var claim in user.FindAll("organization"))
        {
            ParseOrgClaimValue(claim.Value, result);
        }

        foreach (var claim in user.FindAll("org_roles"))
        {
            ParseOrgClaimValue(claim.Value, result);
        }

        return result;
    }

    private static void ParseOrgClaimValue(string raw, HashSet<string> target)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return;
        }

        var trimmed = raw.Trim();
        if (trimmed.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    target.Add(prop.Name);
                }
            }
            catch (JsonException)
            {
                // Ignore malformed JSON claim; DB membership remains authoritative.
            }
            return;
        }

        if (trimmed.StartsWith('['))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                foreach (var item in doc.RootElement.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                    {
                        target.Add(s);
                    }
                    else if (item.ValueKind == JsonValueKind.Object && item.TryGetProperty("alias", out var aliasProp))
                    {
                        if (aliasProp.GetString() is { } alias)
                        {
                            target.Add(alias);
                        }
                    }
                }
            }
            catch (JsonException)
            {
            }
            return;
        }

        target.Add(trimmed);
    }

    private static HashSet<string> ExtractRptPermissions(ClaimsPrincipal user)
    {
        var permissions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var claim in user.FindAll("authorization"))
        {
            try
            {
                using var doc = JsonDocument.Parse(claim.Value);
                if (doc.RootElement.TryGetProperty("permissions", out var permsElement) &&
                    permsElement.ValueKind == JsonValueKind.Array)
                {
                    foreach (var perm in permsElement.EnumerateArray())
                    {
                        var rsname = perm.TryGetProperty("rsname", out var rs) ? rs.GetString() : null;
                        if (string.IsNullOrWhiteSpace(rsname))
                        {
                            continue;
                        }

                        if (perm.TryGetProperty("scopes", out var scopes) && scopes.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var sc in scopes.EnumerateArray())
                            {
                                if (sc.GetString() is { } scopeName)
                                {
                                    permissions.Add($"{rsname}:{scopeName}");
                                }
                            }
                        }
                    }
                }
            }
            catch (JsonException)
            {
            }
        }

        foreach (var claim in user.FindAll("permissions"))
        {
            if (!string.IsNullOrWhiteSpace(claim.Value))
            {
                permissions.Add(claim.Value);
            }
        }

        return permissions;
    }

    private static void RecordDecisionMetric(string tenantId, string resource, string scope, string decision)
    {
        SecurityTelemetry.AuthzDecisionsTotal.Add(1,
            new KeyValuePair<string, object?>("tenant.id", tenantId),
            new KeyValuePair<string, object?>("resource", resource),
            new KeyValuePair<string, object?>("scope", scope),
            new KeyValuePair<string, object?>("decision", decision));
    }
}
