using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;

namespace TenantSecurity.Tests;

public sealed class TenantIsolationAndPrivilegeTests
{
    [Fact]
    public async Task HorizontalIdor_OwnerOfNorte_CannotReadOrModifySulResources()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var helenaToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "helena.norte");
        var patriciaToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "patricia.sul");

        // Obtain a real product ID from org-plural-sul as Sul owner
        using var sulProductsReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-sul/products", patriciaToken);
        var sulProductsResp = await client.SendAsync(sulProductsReq);
        sulProductsResp.EnsureSuccessStatusCode();
        var sulProducts = await sulProductsResp.Content.ReadFromJsonAsync<JsonElement[]>();
        var sulProductId = sulProducts![0].GetProperty("id").GetGuid();

        // Cross-tenant attempts by Norte Owner targeting Sul must return 403 Forbidden
        using var readProductsIdor = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-sul/products", helenaToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(readProductsIdor)).StatusCode);

        using var readOrdersIdor = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-sul/orders", helenaToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(readOrdersIdor)).StatusCode);

        using var updatePriceIdor = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Patch,
            $"/api/orgs/org-plural-sul/products/{sulProductId}/price",
            helenaToken,
            new { price = 1.00m });
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(updatePriceIdor)).StatusCode);

        using var inviteUserIdor = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post,
            "/api/orgs/org-plural-sul/users",
            helenaToken,
            new
            {
                username = "intruder.sul",
                displayName = "Intruder",
                email = "intruder@norte.example",
                role = "Operator"
            });
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(inviteUserIdor)).StatusCode);

        // Verify Sul audit trail recorded the blocked IDOR attempt
        using var sulAuditReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-sul/audit-logs", patriciaToken);
        var sulAuditResp = await client.SendAsync(sulAuditReq);
        sulAuditResp.EnsureSuccessStatusCode();
        var logs = await sulAuditResp.Content.ReadFromJsonAsync<JsonElement[]>();
        Assert.Contains(logs!, l =>
            l.GetProperty("action").GetString() == "IDOR_CROSS_TENANT_ATTEMPT" &&
            l.GetProperty("actorUsername").GetString() == "helena.norte" &&
            l.GetProperty("decision").GetString() == "Deny");
    }

    [Fact]
    public async Task VerticalPrivilegeEscalation_OperatorCanEditDescriptionOnly_ForbiddenOnPriceAndUsers()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var operatorToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "lucas.norte");

        using var listReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-norte/products", operatorToken);
        var listResp = await client.SendAsync(listReq);
        listResp.EnsureSuccessStatusCode();
        var products = await listResp.Content.ReadFromJsonAsync<JsonElement[]>();
        var productId = products![0].GetProperty("id").GetGuid();

        // Operator CAN edit product description
        using var editDescReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Patch,
            $"/api/orgs/org-plural-norte/products/{productId}/description",
            operatorToken,
            new { description = "Descrição técnica revisada pelo operador de catálogo." });
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(editDescReq)).StatusCode);

        // Operator CANNOT update price -> 403 Forbidden
        using var editPriceReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Patch,
            $"/api/orgs/org-plural-norte/products/{productId}/price",
            operatorToken,
            new { price = 10.00m });
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(editPriceReq)).StatusCode);

        // Operator CANNOT create products -> 403 Forbidden
        using var createProductReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post,
            "/api/orgs/org-plural-norte/products",
            operatorToken,
            new { sku = "NRT-TEST-999", name = "Teste", description = "Desc", price = 99m, stockQuantity = 5 });
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(createProductReq)).StatusCode);

        // Operator CANNOT manage users or rotate credentials -> 403 Forbidden
        using var usersReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-norte/users", operatorToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(usersReq)).StatusCode);

        using var rotateReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/orgs/org-plural-norte/credentials/rotate", operatorToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(rotateReq)).StatusCode);
    }

    [Fact]
    public async Task DelegatedAdministration_OwnerCanInviteAndRevokeOperator_ManagerCannotAdministerUsers()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var ownerToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "helena.norte");
        var managerToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "marcos.norte");

        // Manager cannot invite users -> 403
        using var managerInviteReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post,
            "/api/orgs/org-plural-norte/users",
            managerToken,
            new
            {
                username = "unauthorized.invite",
                displayName = "Nao Permitido",
                email = "x@norte.example",
                role = "Operator"
            });
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(managerInviteReq)).StatusCode);

        // Owner cannot escalate delegated invite to Owner -> 400
        using var ownerEscalationReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post,
            "/api/orgs/org-plural-norte/users",
            ownerToken,
            new
            {
                username = "second.owner",
                displayName = "Second Owner",
                email = "owner2@norte.example",
                role = "Owner"
            });
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(ownerEscalationReq)).StatusCode);

        // Owner invites a new Operator in own org
        using var inviteReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post,
            "/api/orgs/org-plural-norte/users",
            ownerToken,
            new
            {
                username = "beatriz.norte",
                displayName = "Beatriz Lima",
                email = "beatriz@norte.vitrineplural.example",
                role = "Operator"
            });
        var inviteResp = await client.SendAsync(inviteReq);
        Assert.Equal(HttpStatusCode.Created, inviteResp.StatusCode);
        var createdMember = await inviteResp.Content.ReadFromJsonAsync<JsonElement>();
        var memberId = createdMember.GetProperty("id").GetGuid();

        // Newly invited Operator logs in via PKCE and can read products in org-plural-norte
        var beatrizToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "beatriz.norte");
        using var readOwnReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-norte/products", beatrizToken);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(readOwnReq)).StatusCode);

        // Owner revokes Beatriz; subsequent API calls are immediately denied with 403
        using var revokeReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Delete, $"/api/orgs/org-plural-norte/users/{memberId}", ownerToken);
        Assert.Equal(HttpStatusCode.NoContent, (await client.SendAsync(revokeReq)).StatusCode);

        using var postRevokeReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-norte/products", beatrizToken);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(postRevokeReq)).StatusCode);
    }

    [Fact]
    public async Task CredentialRotation_InvalidatesPreviousSecretAndRecordsAuditTrail()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var ownerToken = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "helena.norte");

        // Rotate first time -> obtain v2 secret
        using var rotateV2Req = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/orgs/org-plural-norte/credentials/rotate", ownerToken);
        var rotateV2Resp = await client.SendAsync(rotateV2Req);
        rotateV2Resp.EnsureSuccessStatusCode();
        var v2Json = await rotateV2Resp.Content.ReadFromJsonAsync<JsonElement>();
        var v2Secret = v2Json.GetProperty("plaintextSecret").GetString()!;

        // Verify v2 secret succeeds
        var verifyV2Resp = await client.PostAsJsonAsync("/api/integrations/verify-key", new { apiKey = v2Secret });
        Assert.Equal(HttpStatusCode.OK, verifyV2Resp.StatusCode);

        // Rotate second time -> obtain v3 secret and revoke v2
        using var rotateV3Req = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Post, "/api/orgs/org-plural-norte/credentials/rotate", ownerToken);
        var rotateV3Resp = await client.SendAsync(rotateV3Req);
        rotateV3Resp.EnsureSuccessStatusCode();
        var v3Json = await rotateV3Resp.Content.ReadFromJsonAsync<JsonElement>();
        var v3Secret = v3Json.GetProperty("plaintextSecret").GetString()!;

        // Old v2 secret must now fail with 401 Unauthorized
        var verifyOldResp = await client.PostAsJsonAsync("/api/integrations/verify-key", new { apiKey = v2Secret });
        Assert.Equal(HttpStatusCode.Unauthorized, verifyOldResp.StatusCode);

        // New v3 secret succeeds
        var verifyV3Resp = await client.PostAsJsonAsync("/api/integrations/verify-key", new { apiKey = v3Secret });
        Assert.Equal(HttpStatusCode.OK, verifyV3Resp.StatusCode);

        // Audit logs reflect rotation and rejected revoked credential
        using var auditReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-norte/audit-logs", ownerToken);
        var logs = await (await client.SendAsync(auditReq)).Content.ReadFromJsonAsync<JsonElement[]>();
        Assert.Contains(logs!, l => l.GetProperty("action").GetString() == "CREDENTIAL_ROTATED");
        Assert.Contains(logs!, l => l.GetProperty("action").GetString() == "CREDENTIAL_REJECTED_REVOKED");
    }
}
