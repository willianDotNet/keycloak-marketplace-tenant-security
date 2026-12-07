using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace TenantSecurity.Tests;

public sealed class TenantSecurityWebFactory : WebApplicationFactory<Program>
{
    private readonly bool _useInMemory;
    private readonly string? _postgresConnectionString;

    public TenantSecurityWebFactory(bool useInMemory = true, string? postgresConnectionString = null)
    {
        _useInMemory = useInMemory;
        _postgresConnectionString = postgresConnectionString;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, config) =>
        {
            var overrides = new Dictionary<string, string?>
            {
                ["UseInMemoryDatabase"] = _useInMemory ? "true" : "false",
                ["InMemoryDatabaseName"] = $"test-db-{Guid.NewGuid():N}",
                ["OpenTelemetry:Enabled"] = "false",
                ["Auth:EnableDevOidc"] = "true"
            };

            if (!_useInMemory && !string.IsNullOrWhiteSpace(_postgresConnectionString))
            {
                overrides["ConnectionStrings:DefaultConnection"] = _postgresConnectionString;
            }

            config.AddInMemoryCollection(overrides);
        });
    }

    public static async Task<string> LoginWithPkceAsync(HttpClient client, string username)
    {
        var verifierBytes = RandomNumberGenerator.GetBytes(36);
        var codeVerifier = Base64UrlEncode(verifierBytes);
        var challengeBytes = SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier));
        var codeChallenge = Base64UrlEncode(challengeBytes);
        const string redirectUri = "http://localhost:5173/callback";

        var authUrl =
            $"/api/auth/authorize?client_id=vitrine-plural-web" +
            $"&redirect_uri={Uri.EscapeDataString(redirectUri)}" +
            $"&response_type=code" +
            $"&code_challenge={Uri.EscapeDataString(codeChallenge)}" +
            $"&code_challenge_method=S256" +
            $"&persona={Uri.EscapeDataString(username)}" +
            $"&mode=json";

        var authResponse = await client.GetAsync(authUrl);
        authResponse.EnsureSuccessStatusCode();

        var authJson = await authResponse.Content.ReadFromJsonAsync<JsonElement>();
        var code = authJson.GetProperty("code").GetString()!;

        var tokenResponse = await client.PostAsJsonAsync("/api/auth/token", new
        {
            grantType = "authorization_code",
            code,
            redirectUri,
            clientId = "vitrine-plural-web",
            codeVerifier
        });
        tokenResponse.EnsureSuccessStatusCode();

        var tokenJson = await tokenResponse.Content.ReadFromJsonAsync<JsonElement>();
        return tokenJson.GetProperty("accessToken").GetString()!;
    }

    public static HttpRequestMessage CreateAuthorizedRequest(HttpMethod method, string url, string token, object? body = null)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null)
        {
            request.Content = JsonContent.Create(body);
        }
        return request;
    }

    public static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
