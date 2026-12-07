using System.Security.Claims;
using TenantSecurity.Api.Security;

namespace TenantSecurity.Api.Endpoints;

public static class EndpointAuthHelper
{
    public static async Task<(TenantAccessContext? Context, IResult? Failure)> AuthorizeAsync(
        ClaimsPrincipal user,
        ITenantAuthorizationService authz,
        string orgId,
        string resource,
        string scope,
        CancellationToken cancellationToken)
    {
        var decision = await authz.EvaluateAsync(user, orgId, resource, scope, cancellationToken);
        if (decision.Allowed && decision.Context is not null)
        {
            return (decision.Context, null);
        }

        return (null, Results.Json(
            new
            {
                error = "forbidden",
                resource,
                scope,
                organizationId = orgId,
                message = decision.Reason
            },
            statusCode: StatusCodes.Status403Forbidden));
    }
}
