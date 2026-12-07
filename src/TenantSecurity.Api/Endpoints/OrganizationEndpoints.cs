using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Security;
using TenantSecurity.Api.Telemetry;

namespace TenantSecurity.Api.Endpoints;

public static class OrganizationEndpoints
{
    public static void MapOrganizationEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/organizations", async (
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var orgIds = await authz.ResolveUserOrganizationsAsync(user, ct);
            var orgs = await db.Organizations
                .AsNoTracking()
                .Where(o => orgIds.Contains(o.Id))
                .OrderBy(o => o.Id)
                .ToListAsync(ct);

            var username = TenantAuthorizationService.ExtractUsername(user);
            var memberships = await db.OrganizationMembers
                .AsNoTracking()
                .Where(m => m.Username == username && m.IsActive)
                .ToDictionaryAsync(m => m.OrganizationId, m => m.Role, ct);

            return Results.Ok(orgs.Select(o => new
            {
                o.Id,
                o.DisplayName,
                o.TaxId,
                o.Domain,
                o.CreatedAtUtc,
                CallerRole = memberships.GetValueOrDefault(o.Id)
            }));
        }).RequireAuthorization();

        app.MapPost("/api/organizations", async (
            CreateOrganizationRequest request,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var username = TenantAuthorizationService.ExtractUsername(user);
            if (string.IsNullOrWhiteSpace(username))
            {
                return Results.Unauthorized();
            }

            var slug = request.Id.Trim().ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(slug) || slug.Length < 4 || slug.Contains(' '))
            {
                return Results.BadRequest(new { message = "Organization id must be a URL-safe slug (at least 4 characters)." });
            }

            if (await db.Organizations.AnyAsync(o => o.Id == slug, ct))
            {
                return Results.Conflict(new { message = $"Organization '{slug}' already exists." });
            }

            var org = new Organization
            {
                Id = slug,
                DisplayName = request.DisplayName.Trim(),
                TaxId = request.TaxId.Trim(),
                Domain = request.Domain.Trim(),
                CreatedAtUtc = DateTimeOffset.UtcNow
            };

            var displayName = user.FindFirstValue("name") ?? username;
            var email = user.FindFirstValue("email") ?? $"{username}@{org.Domain}";

            db.Organizations.Add(org);
            db.OrganizationMembers.Add(new OrganizationMember
            {
                OrganizationId = org.Id,
                Username = username,
                DisplayName = displayName,
                Email = email,
                Role = TenantRole.Owner,
                InvitedBy = username,
                IsActive = true,
                CreatedAtUtc = DateTimeOffset.UtcNow
            });

            var cred = CredentialHashing.GenerateSecret(org.Id);
            db.OrganizationCredentials.Add(new OrganizationCredential
            {
                OrganizationId = org.Id,
                KeyId = cred.KeyId,
                KeyPrefix = cred.KeyPrefix,
                SecretHash = cred.SecretHash,
                Version = 1,
                IsActive = true,
                CreatedBy = username,
                CreatedAtUtc = DateTimeOffset.UtcNow
            });

            await db.SaveChangesAsync(ct);

            await authz.RecordAuditAsync(
                org.Id,
                username,
                nameof(TenantRole.Owner),
                "ORGANIZATION_CREATED",
                PolicyResources.OrgUsers,
                PolicyScopes.Invite,
                "Allow",
                $"Created organization '{org.Id}' with initial Owner '{username}'.",
                ct);

            return Results.Created($"/api/orgs/{org.Id}", org);
        }).RequireAuthorization();

        var orgGroup = app.MapGroup("/api/orgs/{orgId}")
            .RequireAuthorization()
            .WithTags("Organization Team & Audit");

        orgGroup.MapGet("/users", async (
            string orgId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (_, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgUsers, PolicyScopes.Read, ct);
            if (failure is not null) return failure;

            var members = await db.OrganizationMembers
                .AsNoTracking()
                .Where(m => m.OrganizationId == orgId && m.IsActive)
                .OrderByDescending(m => m.Role)
                .ThenBy(m => m.Username)
                .Select(m => new OrganizationMemberDto(
                    m.Id, m.OrganizationId, m.Username, m.DisplayName, m.Email,
                    m.Role, m.InvitedBy, m.IsActive, m.CreatedAtUtc))
                .ToListAsync(ct);

            return Results.Ok(members);
        });

        orgGroup.MapPost("/users", async (
            string orgId,
            InviteOrganizationMemberRequest request,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgUsers, PolicyScopes.Invite, ct);
            if (failure is not null) return failure;

            if (request.Role == TenantRole.Owner)
            {
                return Results.BadRequest(new
                {
                    message = "Delegated administration only permits registering Manager or Operator roles."
                });
            }

            var normalizedUsername = request.Username.Trim().ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(normalizedUsername))
            {
                return Results.BadRequest(new { message = "Username is required." });
            }

            var existsInAnotherOrg = await db.OrganizationMembers
                .AnyAsync(m => m.Username == normalizedUsername && m.OrganizationId != orgId && m.IsActive, ct);
            if (existsInAnotherOrg)
            {
                return Results.Conflict(new
                {
                    message = $"Username '{normalizedUsername}' is already bound to another seller organization."
                });
            }

            var existingInOrg = await db.OrganizationMembers
                .FirstOrDefaultAsync(m => m.OrganizationId == orgId && m.Username == normalizedUsername, ct);

            if (existingInOrg is not null && existingInOrg.IsActive)
            {
                return Results.Conflict(new { message = $"Member '{normalizedUsername}' already exists in '{orgId}'." });
            }

            OrganizationMember member;
            if (existingInOrg is not null)
            {
                existingInOrg.DisplayName = request.DisplayName.Trim();
                existingInOrg.Email = request.Email.Trim();
                existingInOrg.Role = request.Role;
                existingInOrg.InvitedBy = context!.Username;
                existingInOrg.IsActive = true;
                member = existingInOrg;
            }
            else
            {
                member = new OrganizationMember
                {
                    OrganizationId = orgId,
                    Username = normalizedUsername,
                    DisplayName = request.DisplayName.Trim(),
                    Email = request.Email.Trim(),
                    Role = request.Role,
                    InvitedBy = context!.Username,
                    IsActive = true,
                    CreatedAtUtc = DateTimeOffset.UtcNow
                };
                db.OrganizationMembers.Add(member);
            }

            await db.SaveChangesAsync(ct);

            SecurityTelemetry.DelegatedUsersChangedTotal.Add(1,
                new KeyValuePair<string, object?>("tenant.id", orgId),
                new KeyValuePair<string, object?>("operation", "invite"));

            await authz.RecordAuditAsync(
                orgId,
                context!.Username,
                context.Role.ToString(),
                "DELEGATED_USER_INVITED",
                PolicyResources.OrgUsers,
                PolicyScopes.Invite,
                "Allow",
                $"Owner '{context.Username}' registered '{member.Username}' with role '{member.Role}'.",
                ct);

            return Results.Created($"/api/orgs/{orgId}/users/{member.Id}", new OrganizationMemberDto(
                member.Id, member.OrganizationId, member.Username, member.DisplayName,
                member.Email, member.Role, member.InvitedBy, member.IsActive, member.CreatedAtUtc));
        });

        orgGroup.MapDelete("/users/{memberId:guid}", async (
            string orgId,
            Guid memberId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgUsers, PolicyScopes.Remove, ct);
            if (failure is not null) return failure;

            var member = await db.OrganizationMembers
                .FirstOrDefaultAsync(m => m.Id == memberId && m.OrganizationId == orgId && m.IsActive, ct);

            if (member is null)
            {
                return Results.NotFound(new { message = "Member not found in this organization." });
            }

            if (string.Equals(member.Username, context!.Username, StringComparison.OrdinalIgnoreCase))
            {
                return Results.BadRequest(new { message = "Organization Owner cannot revoke their own membership." });
            }

            member.IsActive = false;
            await db.SaveChangesAsync(ct);

            SecurityTelemetry.DelegatedUsersChangedTotal.Add(1,
                new KeyValuePair<string, object?>("tenant.id", orgId),
                new KeyValuePair<string, object?>("operation", "remove"));

            await authz.RecordAuditAsync(
                orgId,
                context.Username,
                context.Role.ToString(),
                "DELEGATED_USER_REVOKED",
                PolicyResources.OrgUsers,
                PolicyScopes.Remove,
                "Allow",
                $"Owner '{context.Username}' revoked access for '{member.Username}'.",
                ct);

            return Results.NoContent();
        });

        orgGroup.MapGet("/audit-logs", async (
            string orgId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (_, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgAudit, PolicyScopes.Read, ct);
            if (failure is not null) return failure;

            var logs = await db.SecurityAuditLogs
                .AsNoTracking()
                .Where(a => a.OrganizationId == orgId)
                .OrderByDescending(a => a.OccurredAtUtc)
                .Take(100)
                .ToListAsync(ct);

            return Results.Ok(logs);
        });
    }
}
