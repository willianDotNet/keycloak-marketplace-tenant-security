using TenantSecurity.Api.Domain;

namespace TenantSecurity.Api.Security;

public static class PolicyResources
{
    public const string CatalogProduct = "catalog-product";
    public const string ProductPrice = "product-price";
    public const string OrgUsers = "org-users";
    public const string OrgOrders = "org-orders";
    public const string OrgCredentials = "org-credentials";
    public const string OrgAudit = "org-audit";
}

public static class PolicyScopes
{
    public const string Read = "read";
    public const string Write = "write";
    public const string EditDescription = "edit-description";
    public const string Update = "update";
    public const string Invite = "invite";
    public const string Remove = "remove";
    public const string Manage = "manage";
    public const string Rotate = "rotate";
}

public static class KeycloakPolicyCatalog
{
    private static readonly Dictionary<(string Resource, string Scope), TenantRole[]> PolicyMatrix = new()
    {
        [(PolicyResources.CatalogProduct, PolicyScopes.Read)] = [TenantRole.Owner, TenantRole.Manager, TenantRole.Operator],
        [(PolicyResources.CatalogProduct, PolicyScopes.Write)] = [TenantRole.Owner, TenantRole.Manager],
        [(PolicyResources.CatalogProduct, PolicyScopes.EditDescription)] = [TenantRole.Owner, TenantRole.Manager, TenantRole.Operator],
        [(PolicyResources.ProductPrice, PolicyScopes.Read)] = [TenantRole.Owner, TenantRole.Manager, TenantRole.Operator],
        [(PolicyResources.ProductPrice, PolicyScopes.Update)] = [TenantRole.Owner, TenantRole.Manager],
        [(PolicyResources.OrgOrders, PolicyScopes.Read)] = [TenantRole.Owner, TenantRole.Manager, TenantRole.Operator],
        [(PolicyResources.OrgOrders, PolicyScopes.Manage)] = [TenantRole.Owner, TenantRole.Manager],
        [(PolicyResources.OrgUsers, PolicyScopes.Read)] = [TenantRole.Owner],
        [(PolicyResources.OrgUsers, PolicyScopes.Invite)] = [TenantRole.Owner],
        [(PolicyResources.OrgUsers, PolicyScopes.Remove)] = [TenantRole.Owner],
        [(PolicyResources.OrgCredentials, PolicyScopes.Read)] = [TenantRole.Owner],
        [(PolicyResources.OrgCredentials, PolicyScopes.Rotate)] = [TenantRole.Owner],
        [(PolicyResources.OrgAudit, PolicyScopes.Read)] = [TenantRole.Owner, TenantRole.Manager]
    };

    public static bool IsRoleAllowed(TenantRole role, string resource, string scope) =>
        PolicyMatrix.TryGetValue((resource, scope), out var allowedRoles) && allowedRoles.Contains(role);

    public static IReadOnlyList<string> GetPermissionsForRole(TenantRole role) =>
        PolicyMatrix
            .Where(kv => kv.Value.Contains(role))
            .Select(kv => $"{kv.Key.Resource}:{kv.Key.Scope}")
            .OrderBy(p => p, StringComparer.Ordinal)
            .ToArray();

    public static IReadOnlyList<object> GetKeycloakAuthorizationPermissions(TenantRole role) =>
        PolicyMatrix
            .Where(kv => kv.Value.Contains(role))
            .GroupBy(kv => kv.Key.Resource)
            .Select(group => new
            {
                rsname = group.Key,
                scopes = group.Select(g => g.Key.Scope).ToArray()
            })
            .Cast<object>()
            .ToArray();
}
