# Architecture — B2B Vitrine Plural (`keycloak-marketplace-tenant-security`)

## Overview

The platform simulates B2B administration of seller stores on the **Vitrine Plural** marketplace, where each seller is isolated in its own organization (`org-plural-norte`, `org-plural-sul`), manages its delegated team (`Owner` → `Manager` / `Operator`), and has every call validated by organization, resource, and scope in the .NET 10 backend.

```mermaid
flowchart LR
    SPA["React + TypeScript SPA\n(vitrine-plural-web)"] -->|"1. Auth Code + PKCE (S256)"| IDP["Keycloak 26+ / Dev OIDC\n(Organizations + AuthZ Services)"]
    IDP -->|"2. JWT (organizations + RPT permissions)"| SPA
    SPA -->|"3. Bearer JWT + Route /api/orgs/{orgId}/..."| API["TenantSecurity.Api (.NET 10 Minimal APIs)"]
    API -->|"4. Evaluates Tenant + Resource:Scope + DB Active Membership"| EVAL["TenantAuthorizationService"]
    EVAL -->|"Allow / Deny + TraceId"| AUDIT["SecurityAuditLogs + OpenTelemetry"]
    API --> DB[("PostgreSQL 16 / EF Core InMemory")]
```

## Authorization Code + PKCE (S256) Flow and Multi-Tenant Enforcement

```mermaid
sequenceDiagram
    actor User as User (Owner/Manager/Operator)
    participant SPA as React SPA
    participant OIDC as Keycloak / Dev OIDC
    participant API as TenantSecurity.Api
    participant DB as PostgreSQL / InMemory

    User->>SPA: Select persona / start login
    SPA->>SPA: Generate random code_verifier + code_challenge = BASE64URL(SHA256(verifier))
    SPA->>OIDC: GET /api/auth/authorize?response_type=code&code_challenge=...&code_challenge_method=S256
    OIDC-->>SPA: Return authorization code (single-use, 5 min TTL)
    SPA->>OIDC: POST /api/auth/token (code + code_verifier)
    OIDC->>OIDC: Validate SHA256(code_verifier) == code_challenge in constant time
    OIDC-->>SPA: Access Token JWT + ID Token (organizations + authorization.permissions claims)
    SPA->>API: PATCH /api/orgs/org-plural-norte/products/{id}/price (Bearer JWT)
    API->>DB: Verify org existence and OrganizationMember.IsActive
    API->>API: Evaluate tenant isolation + policy (product-price:update)
    alt User from another org or Operator role
        API->>DB: Write SecurityAuditLog (IDOR_CROSS_TENANT_ATTEMPT or POLICY_DENIED)
        API-->>SPA: 403 Forbidden
    else Owner or Manager of the same org
        API->>DB: Update price + write SecurityAuditLog (Allow)
        API-->>SPA: 200 OK
    end
```

## Resource, Scope, and Role Matrix

| Resource (`rsname`) | Scope (`scope`) | Owner | Manager | Operator |
| :--- | :--- | :---: | :---: | :---: |
| `catalog-product` | `read` | Yes | Yes | Yes |
| `catalog-product` | `write` | Yes | Yes | No (`403`) |
| `catalog-product` | `edit-description` | Yes | Yes | Yes |
| `product-price` | `read` | Yes | Yes | Yes |
| `product-price` | `update` | Yes | Yes | No (`403`) |
| `org-orders` | `read` | Yes | Yes | Yes |
| `org-orders` | `manage` | Yes | Yes | No (`403`) |
| `org-users` | `read`, `invite`, `remove` | Yes | No (`403`) | No (`403`) |
| `org-credentials` | `read`, `rotate` | Yes | No (`403`) | No (`403`) |
| `org-audit` | `read` | Yes | Yes | No (`403`) |
