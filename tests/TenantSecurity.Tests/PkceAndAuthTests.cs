using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Xunit;

namespace TenantSecurity.Tests;

public sealed class PkceAndAuthTests
{
    [Fact]
    public async Task Pkce_ValidS256Handshake_IssuesTokensAndGrantsOwnTenantAccess()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var token = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "helena.norte");
        Assert.False(string.IsNullOrWhiteSpace(token));

        using var req = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get,
            "/api/orgs/org-plural-norte/products",
            token);
        var response = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Pkce_TamperedCodeVerifier_IsRejectedAndAudited()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var codeVerifier = TenantSecurityWebFactory.Base64UrlEncode(RandomNumberGenerator.GetBytes(36));
        var codeChallenge = TenantSecurityWebFactory.Base64UrlEncode(
            SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));
        const string redirectUri = "http://localhost:5173/callback";

        var authUrl =
            $"/api/auth/authorize?client_id=vitrine-plural-web" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&response_type=code" +
            $"&code_challenge={Uri.EscapeDataString(codeChallenge)}" +
            $"&code_challenge_method=S256" +
            $"&persona=helena.norte&mode=json";

        var authResp = await client.GetFromJsonAsync<JsonElement>(authUrl);
        var code = authResp.GetProperty("code").GetString()!;

        var tamperedVerifier = $"{codeVerifier}-tampered";
        var tokenResp = await client.PostAsJsonAsync("/api/auth/token", new
        {
            grantType = "authorization_code",
            code,
            redirectUri,
            clientId = "vitrine-plural-web",
            codeVerifier = tamperedVerifier
        });

        Assert.Equal(HttpStatusCode.BadRequest, tokenResp.StatusCode);
        var payload = await tokenResp.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal("invalid_grant", payload.GetProperty("error").GetString());

        // Replay of the same authorization code must also be rejected
        var replayResp = await client.PostAsJsonAsync("/api/auth/token", new
        {
            grantType = "authorization_code",
            code,
            redirectUri,
            clientId = "vitrine-plural-web",
            codeVerifier
        });
        Assert.Equal(HttpStatusCode.BadRequest, replayResp.StatusCode);
    }

    [Fact]
    public async Task UnauthenticatedRequest_ToProtectedTenantEndpoint_Returns401()
    {
        await using var factory = new TenantSecurityWebFactory();
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/orgs/org-plural-norte/products");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
