using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace TenantSecurity.Api.Telemetry;

public static class SecurityTelemetry
{
    public const string ServiceName = "TenantSecurity.Api";
    public static readonly ActivitySource ActivitySource = new(ServiceName, "1.0.0");
    public static readonly Meter Meter = new(ServiceName, "1.0.0");

    public static readonly Counter<long> AuthzDecisionsTotal = Meter.CreateCounter<long>(
        "authz_decisions_total",
        unit: "{decision}",
        description: "Total authorization policy evaluations segmented by tenant, resource, scope, and decision.");

    public static readonly Counter<long> IdorAttemptsTotal = Meter.CreateCounter<long>(
        "idor_attempts_total",
        unit: "{attempt}",
        description: "Cross-tenant horizontal access (IDOR) attempts blocked by the backend.");

    public static readonly Counter<long> CredentialsRotatedTotal = Meter.CreateCounter<long>(
        "credentials_rotated_total",
        unit: "{rotation}",
        description: "Total organization API credential rotations executed.");

    public static readonly Counter<long> PkceExchangesTotal = Meter.CreateCounter<long>(
        "pkce_exchanges_total",
        unit: "{exchange}",
        description: "Total PKCE authorization code exchanges segmented by outcome.");

    public static readonly Counter<long> DelegatedUsersChangedTotal = Meter.CreateCounter<long>(
        "delegated_users_changed_total",
        unit: "{operation}",
        description: "Total delegated user invitations and removals per organization.");
}
