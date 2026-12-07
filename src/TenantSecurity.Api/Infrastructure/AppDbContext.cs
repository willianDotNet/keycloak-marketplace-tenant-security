using Microsoft.EntityFrameworkCore;
using TenantSecurity.Api.Domain;

namespace TenantSecurity.Api.Infrastructure;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<OrganizationMember> OrganizationMembers => Set<OrganizationMember>();
    public DbSet<Product> Products => Set<Product>();
    public DbSet<Order> Orders => Set<Order>();
    public DbSet<OrganizationCredential> OrganizationCredentials => Set<OrganizationCredential>();
    public DbSet<SecurityAuditLog> SecurityAuditLogs => Set<SecurityAuditLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Organization>(entity =>
        {
            entity.HasKey(o => o.Id);
            entity.Property(o => o.Id).HasMaxLength(64);
            entity.Property(o => o.DisplayName).HasMaxLength(200).IsRequired();
            entity.Property(o => o.TaxId).HasMaxLength(32).IsRequired();
            entity.Property(o => o.Domain).HasMaxLength(200).IsRequired();
        });

        modelBuilder.Entity<OrganizationMember>(entity =>
        {
            entity.HasKey(m => m.Id);
            entity.Property(m => m.OrganizationId).HasMaxLength(64).IsRequired();
            entity.Property(m => m.Username).HasMaxLength(128).IsRequired();
            entity.Property(m => m.Email).HasMaxLength(256).IsRequired();
            entity.Property(m => m.Role).HasConversion<string>().HasMaxLength(32);
            entity.HasIndex(m => new { m.OrganizationId, m.Username }).IsUnique();
        });

        modelBuilder.Entity<Product>(entity =>
        {
            entity.HasKey(p => p.Id);
            entity.Property(p => p.OrganizationId).HasMaxLength(64).IsRequired();
            entity.Property(p => p.Sku).HasMaxLength(64).IsRequired();
            entity.Property(p => p.Name).HasMaxLength(200).IsRequired();
            entity.Property(p => p.Price).HasPrecision(18, 2);
            entity.HasIndex(p => new { p.OrganizationId, p.Sku }).IsUnique();
        });

        modelBuilder.Entity<Order>(entity =>
        {
            entity.HasKey(o => o.Id);
            entity.Property(o => o.OrganizationId).HasMaxLength(64).IsRequired();
            entity.Property(o => o.OrderNumber).HasMaxLength(64).IsRequired();
            entity.Property(o => o.TotalAmount).HasPrecision(18, 2);
            entity.HasIndex(o => new { o.OrganizationId, o.OrderNumber }).IsUnique();
        });

        modelBuilder.Entity<OrganizationCredential>(entity =>
        {
            entity.HasKey(c => c.Id);
            entity.Property(c => c.OrganizationId).HasMaxLength(64).IsRequired();
            entity.Property(c => c.KeyId).HasMaxLength(64).IsRequired();
            entity.Property(c => c.KeyPrefix).HasMaxLength(64).IsRequired();
            entity.Property(c => c.SecretHash).HasMaxLength(256).IsRequired();
            entity.HasIndex(c => c.KeyId).IsUnique();
        });

        modelBuilder.Entity<SecurityAuditLog>(entity =>
        {
            entity.HasKey(a => a.Id);
            entity.Property(a => a.OrganizationId).HasMaxLength(64).IsRequired();
            entity.Property(a => a.ActorUsername).HasMaxLength(128).IsRequired();
            entity.Property(a => a.Action).HasMaxLength(128).IsRequired();
            entity.Property(a => a.Decision).HasMaxLength(32).IsRequired();
            entity.HasIndex(a => new { a.OrganizationId, a.OccurredAtUtc });
        });
    }
}
