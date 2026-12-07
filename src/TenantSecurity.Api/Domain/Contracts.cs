namespace TenantSecurity.Api.Domain;

public sealed record CreateOrganizationRequest(
    string Id,
    string DisplayName,
    string TaxId,
    string Domain);

public sealed record CreateProductRequest(
    string Sku,
    string Name,
    string Description,
    decimal Price,
    int StockQuantity);

public sealed record UpdateProductDescriptionRequest(
    string Description,
    string? Name = null);

public sealed record UpdateProductPriceRequest(
    decimal Price);

public sealed record UpdateOrderStatusRequest(
    string Status);

public sealed record InviteOrganizationMemberRequest(
    string Username,
    string DisplayName,
    string Email,
    TenantRole Role);

public sealed record OrganizationMemberDto(
    Guid Id,
    string OrganizationId,
    string Username,
    string DisplayName,
    string Email,
    TenantRole Role,
    string InvitedBy,
    bool IsActive,
    DateTimeOffset CreatedAtUtc);

public sealed record CredentialMetadataDto(
    Guid Id,
    string OrganizationId,
    string KeyId,
    string KeyPrefix,
    int Version,
    bool IsActive,
    string CreatedBy,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? RevokedAtUtc,
    string? RevokedBy);

public sealed record RotateCredentialResponse(
    string KeyId,
    string KeyPrefix,
    int Version,
    string PlaintextSecret,
    DateTimeOffset CreatedAtUtc,
    int RevokedPreviousCount);

public sealed record VerifyIntegrationKeyRequest(
    string ApiKey);

public sealed record VerifyIntegrationKeyResponse(
    bool Valid,
    string OrganizationId,
    string KeyId,
    int Version);

public sealed record PersonaDto(
    string Username,
    string DisplayName,
    string Email,
    string OrganizationId,
    string OrganizationName,
    TenantRole Role,
    IReadOnlyCollection<string> Permissions);

public sealed record TokenExchangeRequest(
    string GrantType,
    string Code,
    string RedirectUri,
    string ClientId,
    string CodeVerifier);

public sealed record TokenExchangeResponse(
    string AccessToken,
    string IdToken,
    string TokenType,
    int ExpiresIn,
    string Scope,
    string OrganizationId,
    string Role,
    IReadOnlyCollection<string> Permissions);
