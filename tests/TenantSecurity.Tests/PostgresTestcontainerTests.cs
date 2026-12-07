using System.Diagnostics;
using System.Net;
using Testcontainers.PostgreSql;
using Xunit;

namespace TenantSecurity.Tests;

public sealed class DockerFactAttribute : FactAttribute
{
    private static readonly Lazy<bool> DockerAvailable = new(CheckDockerAvailable);

    public DockerFactAttribute()
    {
        if (!DockerAvailable.Value)
        {
            Skip = "Docker daemon unavailable in current environment; skipping Testcontainers.PostgreSql test.";
        }
    }

    private static bool CheckDockerAvailable()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "docker",
                Arguments = "info",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            });
            if (process is null) return false;
            if (!process.WaitForExit(3000))
            {
                process.Kill(entireProcessTree: true);
                return false;
            }
            return process.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}

public sealed class PostgresTestcontainerTests
{
    [DockerFact]
    public async Task RealPostgresContainer_EnforcesTenantIsolationAndPkce()
    {
        await using var postgres = new PostgreSqlBuilder()
            .WithImage("postgres:16-alpine")
            .WithDatabase("vitrine_plural_test")
            .WithUsername("vitrine")
            .WithPassword("vitrine_test_pass")
            .Build();

        await postgres.StartAsync();

        await using var factory = new TenantSecurityWebFactory(
            useInMemory: false,
            postgresConnectionString: postgres.GetConnectionString());
        using var client = factory.CreateClient();

        var token = await TenantSecurityWebFactory.LoginWithPkceAsync(client, "helena.norte");

        using var ownReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-norte/products", token);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(ownReq)).StatusCode);

        using var crossReq = TenantSecurityWebFactory.CreateAuthorizedRequest(
            HttpMethod.Get, "/api/orgs/org-plural-sul/products", token);
        Assert.Equal(HttpStatusCode.Forbidden, (await client.SendAsync(crossReq)).StatusCode);
    }
}
