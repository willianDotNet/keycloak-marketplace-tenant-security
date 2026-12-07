using Microsoft.EntityFrameworkCore;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Security;

namespace TenantSecurity.Api.Infrastructure;

public static class SeedData
{
    private static readonly SemaphoreSlim SeedLock = new(1, 1);

    public static async Task EnsureSeededAsync(AppDbContext db, CancellationToken cancellationToken = default)
    {
        await SeedLock.WaitAsync(cancellationToken);
        try
        {
            if (await db.Organizations.AnyAsync(cancellationToken))
            {
                return;
            }

        var now = DateTimeOffset.UtcNow;

        db.Organizations.AddRange(
            new Organization
            {
                Id = "org-plural-norte",
                DisplayName = "Distribuidora Norte B2B",
                TaxId = "12.345.678/0001-90",
                Domain = "norte.vitrineplural.example",
                CreatedAtUtc = now.AddDays(-30)
            },
            new Organization
            {
                Id = "org-plural-sul",
                DisplayName = "Atacado Sul Industrial",
                TaxId = "98.765.432/0001-10",
                Domain = "sul.vitrineplural.example",
                CreatedAtUtc = now.AddDays(-25)
            });

        db.OrganizationMembers.AddRange(
            new OrganizationMember
            {
                OrganizationId = "org-plural-norte",
                Username = "helena.norte",
                DisplayName = "Helena Vasconcelos",
                Email = "helena@norte.vitrineplural.example",
                Role = TenantRole.Owner,
                InvitedBy = "system",
                IsActive = true,
                CreatedAtUtc = now.AddDays(-30)
            },
            new OrganizationMember
            {
                OrganizationId = "org-plural-norte",
                Username = "marcos.norte",
                DisplayName = "Marcos Azevedo",
                Email = "marcos@norte.vitrineplural.example",
                Role = TenantRole.Manager,
                InvitedBy = "helena.norte",
                IsActive = true,
                CreatedAtUtc = now.AddDays(-20)
            },
            new OrganizationMember
            {
                OrganizationId = "org-plural-norte",
                Username = "lucas.norte",
                DisplayName = "Lucas Ferreira",
                Email = "lucas@norte.vitrineplural.example",
                Role = TenantRole.Operator,
                InvitedBy = "helena.norte",
                IsActive = true,
                CreatedAtUtc = now.AddDays(-15)
            },
            new OrganizationMember
            {
                OrganizationId = "org-plural-sul",
                Username = "patricia.sul",
                DisplayName = "Patricia Dorneles",
                Email = "patricia@sul.vitrineplural.example",
                Role = TenantRole.Owner,
                InvitedBy = "system",
                IsActive = true,
                CreatedAtUtc = now.AddDays(-25)
            },
            new OrganizationMember
            {
                OrganizationId = "org-plural-sul",
                Username = "rafael.sul",
                DisplayName = "Rafael Becker",
                Email = "rafael@sul.vitrineplural.example",
                Role = TenantRole.Manager,
                InvitedBy = "patricia.sul",
                IsActive = true,
                CreatedAtUtc = now.AddDays(-18)
            },
            new OrganizationMember
            {
                OrganizationId = "org-plural-sul",
                Username = "camila.sul",
                DisplayName = "Camila Duarte",
                Email = "camila@sul.vitrineplural.example",
                Role = TenantRole.Operator,
                InvitedBy = "patricia.sul",
                IsActive = true,
                CreatedAtUtc = now.AddDays(-12)
            });

        db.Products.AddRange(
            new Product
            {
                OrganizationId = "org-plural-norte",
                Sku = "NRT-CABO-100M",
                Name = "Cabo Rede Cat6 Blindado (Caixa 100m)",
                Description = "Cabo UTP Cat6 para infraestrutura corporativa com certificação ANATEL.",
                Price = 689.90m,
                StockQuantity = 42,
                UpdatedBy = "marcos.norte",
                UpdatedAtUtc = now.AddDays(-2)
            },
            new Product
            {
                OrganizationId = "org-plural-norte",
                Sku = "NRT-RACK-24U",
                Name = "Rack Servidor 24U Piso Fechado",
                Description = "Rack padrão 19 polegadas com ventilação forçada e porta perfurada.",
                Price = 2490.00m,
                StockQuantity = 9,
                UpdatedBy = "helena.norte",
                UpdatedAtUtc = now.AddDays(-1)
            },
            new Product
            {
                OrganizationId = "org-plural-sul",
                Sku = "SUL-INV-3KW",
                Name = "Inversor Solar Trifásico 3kW",
                Description = "Inversor industrial MPPT duplo com monitoramento Wi-Fi.",
                Price = 4150.00m,
                StockQuantity = 14,
                UpdatedBy = "rafael.sul",
                UpdatedAtUtc = now.AddDays(-3)
            },
            new Product
            {
                OrganizationId = "org-plural-sul",
                Sku = "SUL-MOD-550W",
                Name = "Módulo Fotovoltaico Monocristalino 550W",
                Description = "Painel solar Half-Cell de alta eficiência para galpões logísticos.",
                Price = 780.00m,
                StockQuantity = 110,
                UpdatedBy = "patricia.sul",
                UpdatedAtUtc = now.AddDays(-1)
            });

        db.Orders.AddRange(
            new Order
            {
                OrganizationId = "org-plural-norte",
                OrderNumber = "PED-NRT-9001",
                BuyerCompany = "Amazonas Telecom Ltda",
                TotalAmount = 6899.00m,
                Status = "Approved",
                CreatedAtUtc = now.AddDays(-4)
            },
            new Order
            {
                OrganizationId = "org-plural-norte",
                OrderNumber = "PED-NRT-9002",
                BuyerCompany = "Belém Data Center S/A",
                TotalAmount = 4980.00m,
                Status = "Pending",
                CreatedAtUtc = now.AddHours(-12)
            },
            new Order
            {
                OrganizationId = "org-plural-sul",
                OrderNumber = "PED-SUL-7001",
                BuyerCompany = "Metalúrgica Gaúcha S/A",
                TotalAmount = 16600.00m,
                Status = "Shipped",
                CreatedAtUtc = now.AddDays(-5)
            });

        var norteCred = CredentialHashing.GenerateSecret("org-plural-norte");
        var sulCred = CredentialHashing.GenerateSecret("org-plural-sul");

        db.OrganizationCredentials.AddRange(
            new OrganizationCredential
            {
                OrganizationId = "org-plural-norte",
                KeyId = norteCred.KeyId,
                KeyPrefix = norteCred.KeyPrefix,
                SecretHash = norteCred.SecretHash,
                Version = 1,
                IsActive = true,
                CreatedBy = "helena.norte",
                CreatedAtUtc = now.AddDays(-29)
            },
            new OrganizationCredential
            {
                OrganizationId = "org-plural-sul",
                KeyId = sulCred.KeyId,
                KeyPrefix = sulCred.KeyPrefix,
                SecretHash = sulCred.SecretHash,
                Version = 1,
                IsActive = true,
                CreatedBy = "patricia.sul",
                CreatedAtUtc = now.AddDays(-24)
            });

        db.SecurityAuditLogs.AddRange(
            new SecurityAuditLog
            {
                OrganizationId = "org-plural-norte",
                ActorUsername = "helena.norte",
                ActorRole = nameof(TenantRole.Owner),
                Action = "ORG_INITIALIZED",
                Resource = PolicyResources.OrgUsers,
                Scope = PolicyScopes.Invite,
                Decision = "Allow",
                Reason = "Organização inicializada com papéis delegados Owner, Manager e Operator.",
                TraceId = "seed-norte-01",
                OccurredAtUtc = now.AddDays(-30)
            },
            new SecurityAuditLog
            {
                OrganizationId = "org-plural-sul",
                ActorUsername = "patricia.sul",
                ActorRole = nameof(TenantRole.Owner),
                Action = "ORG_INITIALIZED",
                Resource = PolicyResources.OrgUsers,
                Scope = PolicyScopes.Invite,
                Decision = "Allow",
                Reason = "Organização inicializada com papéis delegados Owner, Manager e Operator.",
                TraceId = "seed-sul-01",
                OccurredAtUtc = now.AddDays(-25)
            });

            await db.SaveChangesAsync(cancellationToken);
        }
        finally
        {
            SeedLock.Release();
        }
    }
}
