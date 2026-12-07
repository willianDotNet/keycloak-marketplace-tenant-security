namespace TenantSecurity.Api.Security;

public sealed class AuthOptions
{
    public const string SectionName = "Auth";

    public string Authority { get; set; } = string.Empty;
    public string Audience { get; set; } = "vitrine-plural-api";
    public bool RequireHttpsMetadata { get; set; } = false;
    public bool EnableDevOidc { get; set; } = true;
    public string DevIssuer { get; set; } = "https://dev-oidc.vitrineplural.local/realms/vitrine-plural";
    public bool UseRptPermissionsIfPresent { get; set; } = true;
}
