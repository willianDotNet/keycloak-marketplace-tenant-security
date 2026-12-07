using System.IdentityModel.Tokens.Jwt;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using TenantSecurity.Api.Endpoints;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Security;
using TenantSecurity.Api.Telemetry;

var builder = WebApplication.CreateBuilder(args);

var authSection = builder.Configuration.GetSection(AuthOptions.SectionName);
var authOptions = authSection.Get<AuthOptions>() ?? new AuthOptions();
builder.Services.Configure<AuthOptions>(authSection);

var useInMemory = builder.Configuration.GetValue("UseInMemoryDatabase", true);
var inMemoryDatabaseName = builder.Configuration["InMemoryDatabaseName"] ?? "vitrine-plural-db";
var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? "Host=localhost;Port=5432;Database=vitrine_plural;Username=vitrine;Password=vitrine_dev_pass";

builder.Services.AddDbContext<AppDbContext>(options =>
{
    if (useInMemory)
    {
        options.UseInMemoryDatabase(inMemoryDatabaseName);
    }
    else
    {
        options.UseNpgsql(connectionString);
    }
});

var devKeyRing = new DevOidcKeyRing();
builder.Services.AddSingleton(devKeyRing);
builder.Services.AddScoped<ITenantAuthorizationService, TenantAuthorizationService>();
builder.Services.AddScoped<DevOidcService>();

var hasExternalAuthority = !string.IsNullOrWhiteSpace(authOptions.Authority);
var defaultScheme = hasExternalAuthority && !authOptions.EnableDevOidc
    ? "Keycloak"
    : hasExternalAuthority
        ? "DualOidc"
        : JwtBearerDefaults.AuthenticationScheme;

var authBuilder = builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = defaultScheme;
    options.DefaultChallengeScheme = defaultScheme;
});

if (authOptions.EnableDevOidc)
{
    authBuilder.AddJwtBearer(JwtBearerDefaults.AuthenticationScheme, options =>
    {
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = authOptions.DevIssuer,
            ValidateAudience = true,
            ValidAudience = authOptions.Audience,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = devKeyRing.SigningKey,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
    });
}

if (hasExternalAuthority)
{
    authBuilder.AddJwtBearer("Keycloak", options =>
    {
        options.Authority = authOptions.Authority;
        options.Audience = authOptions.Audience;
        options.RequireHttpsMetadata = authOptions.RequireHttpsMetadata;
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidAudience = authOptions.Audience,
            ValidateLifetime = true
        };
    });
}

if (hasExternalAuthority && authOptions.EnableDevOidc)
{
    authBuilder.AddPolicyScheme("DualOidc", "Dev OIDC or Keycloak", options =>
    {
        options.ForwardDefaultSelector = context =>
        {
            var authHeader = context.Request.Headers.Authorization.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(authHeader) &&
                authHeader.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                var token = authHeader["Bearer ".Length..].Trim();
                var handler = new JwtSecurityTokenHandler();
                if (handler.CanReadToken(token))
                {
                    var jwt = handler.ReadJwtToken(token);
                    if (string.Equals(jwt.Issuer, authOptions.DevIssuer, StringComparison.Ordinal))
                    {
                        return JwtBearerDefaults.AuthenticationScheme;
                    }

                    return "Keycloak";
                }
            }

            return JwtBearerDefaults.AuthenticationScheme;
        };
    });
}

builder.Services.AddAuthorization();

builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod();
    });
});

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

var otelEnabled = builder.Configuration.GetValue("OpenTelemetry:Enabled", true);
if (otelEnabled)
{
    var otlpEndpoint = builder.Configuration["OpenTelemetry:OtlpEndpoint"];
    var consoleExporter = builder.Configuration.GetValue("OpenTelemetry:ConsoleExporter", false);

    builder.Services.AddOpenTelemetry()
        .ConfigureResource(r => r.AddService(SecurityTelemetry.ServiceName))
        .WithTracing(tracing =>
        {
            tracing
                .AddSource(SecurityTelemetry.ServiceName)
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation();

            if (!string.IsNullOrWhiteSpace(otlpEndpoint))
            {
                tracing.AddOtlpExporter(o => o.Endpoint = new Uri(otlpEndpoint));
            }
            else if (consoleExporter)
            {
                tracing.AddConsoleExporter();
            }
        })
        .WithMetrics(metrics =>
        {
            metrics
                .AddMeter(SecurityTelemetry.ServiceName)
                .AddAspNetCoreInstrumentation()
                .AddHttpClientInstrumentation();

            if (!string.IsNullOrWhiteSpace(otlpEndpoint))
            {
                metrics.AddOtlpExporter(o => o.Endpoint = new Uri(otlpEndpoint));
            }
            else if (consoleExporter)
            {
                metrics.AddConsoleExporter();
            }
        });
}

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();
    await db.Database.EnsureCreatedAsync();
    await SeedData.EnsureSeededAsync(db);
}

app.UseCors();
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", (IConfiguration config) => Results.Ok(new
{
    status = "healthy",
    service = SecurityTelemetry.ServiceName,
    database = config.GetValue("UseInMemoryDatabase", true) ? "InMemory" : "PostgreSQL",
    devOidcEnabled = config.GetValue("Auth:EnableDevOidc", true),
    keycloakAuthority = config["Auth:Authority"]
})).AllowAnonymous();

app.MapAuthEndpoints();
app.MapOrganizationEndpoints();
app.MapCatalogEndpoints();
app.MapCredentialEndpoints();

app.Run();

public partial class Program;
