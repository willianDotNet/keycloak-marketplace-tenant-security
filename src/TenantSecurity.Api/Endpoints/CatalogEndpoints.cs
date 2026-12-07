using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using TenantSecurity.Api.Domain;
using TenantSecurity.Api.Infrastructure;
using TenantSecurity.Api.Security;

namespace TenantSecurity.Api.Endpoints;

public static class CatalogEndpoints
{
    public static void MapCatalogEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/orgs/{orgId}")
            .RequireAuthorization()
            .WithTags("Catalog & Orders");

        group.MapGet("/products", async (
            string orgId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (_, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.CatalogProduct, PolicyScopes.Read, ct);
            if (failure is not null) return failure;

            var products = await db.Products
                .AsNoTracking()
                .Where(p => p.OrganizationId == orgId)
                .OrderBy(p => p.Sku)
                .ToListAsync(ct);

            return Results.Ok(products);
        });

        group.MapPost("/products", async (
            string orgId,
            CreateProductRequest request,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.CatalogProduct, PolicyScopes.Write, ct);
            if (failure is not null) return failure;

            if (request.Price <= 0)
            {
                return Results.BadRequest(new { message = "Price must be greater than zero." });
            }

            var sku = request.Sku.Trim().ToUpperInvariant();
            if (await db.Products.AnyAsync(p => p.OrganizationId == orgId && p.Sku == sku, ct))
            {
                return Results.Conflict(new { message = $"SKU '{sku}' already exists in '{orgId}'." });
            }

            var product = new Product
            {
                OrganizationId = orgId,
                Sku = sku,
                Name = request.Name.Trim(),
                Description = request.Description.Trim(),
                Price = request.Price,
                StockQuantity = request.StockQuantity,
                UpdatedBy = context!.Username,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };

            db.Products.Add(product);
            await db.SaveChangesAsync(ct);

            await authz.RecordAuditAsync(
                orgId,
                context.Username,
                context.Role.ToString(),
                "PRODUCT_CREATED",
                PolicyResources.CatalogProduct,
                PolicyScopes.Write,
                "Allow",
                $"Created SKU '{product.Sku}' with price {product.Price:F2}.",
                ct);

            return Results.Created($"/api/orgs/{orgId}/products/{product.Id}", product);
        });

        group.MapPatch("/products/{productId:guid}/description", async (
            string orgId,
            Guid productId,
            UpdateProductDescriptionRequest request,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.CatalogProduct, PolicyScopes.EditDescription, ct);
            if (failure is not null) return failure;

            var product = await db.Products
                .FirstOrDefaultAsync(p => p.Id == productId && p.OrganizationId == orgId, ct);

            if (product is null)
            {
                return Results.NotFound(new { message = "Product not found in this organization." });
            }

            product.Description = request.Description.Trim();
            if (!string.IsNullOrWhiteSpace(request.Name))
            {
                product.Name = request.Name.Trim();
            }

            product.UpdatedBy = context!.Username;
            product.UpdatedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);

            await authz.RecordAuditAsync(
                orgId,
                context.Username,
                context.Role.ToString(),
                "PRODUCT_DESCRIPTION_UPDATED",
                PolicyResources.CatalogProduct,
                PolicyScopes.EditDescription,
                "Allow",
                $"Updated description for SKU '{product.Sku}'.",
                ct);

            return Results.Ok(product);
        });

        group.MapPatch("/products/{productId:guid}/price", async (
            string orgId,
            Guid productId,
            UpdateProductPriceRequest request,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.ProductPrice, PolicyScopes.Update, ct);
            if (failure is not null) return failure;

            if (request.Price <= 0)
            {
                return Results.BadRequest(new { message = "Price must be greater than zero." });
            }

            var product = await db.Products
                .FirstOrDefaultAsync(p => p.Id == productId && p.OrganizationId == orgId, ct);

            if (product is null)
            {
                return Results.NotFound(new { message = "Product not found in this organization." });
            }

            var oldPrice = product.Price;
            product.Price = request.Price;
            product.UpdatedBy = context!.Username;
            product.UpdatedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);

            await authz.RecordAuditAsync(
                orgId,
                context.Username,
                context.Role.ToString(),
                "PRODUCT_PRICE_UPDATED",
                PolicyResources.ProductPrice,
                PolicyScopes.Update,
                "Allow",
                $"Updated price for SKU '{product.Sku}' from {oldPrice:F2} to {product.Price:F2}.",
                ct);

            return Results.Ok(product);
        });

        group.MapGet("/orders", async (
            string orgId,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (_, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgOrders, PolicyScopes.Read, ct);
            if (failure is not null) return failure;

            var orders = await db.Orders
                .AsNoTracking()
                .Where(o => o.OrganizationId == orgId)
                .OrderByDescending(o => o.CreatedAtUtc)
                .ToListAsync(ct);

            return Results.Ok(orders);
        });

        group.MapPatch("/orders/{orderId:guid}/status", async (
            string orgId,
            Guid orderId,
            UpdateOrderStatusRequest request,
            ClaimsPrincipal user,
            AppDbContext db,
            ITenantAuthorizationService authz,
            CancellationToken ct) =>
        {
            var (context, failure) = await EndpointAuthHelper.AuthorizeAsync(
                user, authz, orgId, PolicyResources.OrgOrders, PolicyScopes.Manage, ct);
            if (failure is not null) return failure;

            var order = await db.Orders
                .FirstOrDefaultAsync(o => o.Id == orderId && o.OrganizationId == orgId, ct);

            if (order is null)
            {
                return Results.NotFound(new { message = "Order not found in this organization." });
            }

            order.Status = request.Status.Trim();
            await db.SaveChangesAsync(ct);

            await authz.RecordAuditAsync(
                orgId,
                context!.Username,
                context.Role.ToString(),
                "ORDER_STATUS_UPDATED",
                PolicyResources.OrgOrders,
                PolicyScopes.Manage,
                "Allow",
                $"Updated order '{order.OrderNumber}' status to '{order.Status}'.",
                ct);

            return Results.Ok(order);
        });
    }
}
