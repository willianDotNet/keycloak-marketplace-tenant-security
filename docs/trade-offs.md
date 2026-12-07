# Architectural Trade-offs

## 1. Global Roles vs. Client Roles vs. Resource/Scope Policies

| Approach | Pros | Cons | Usage in this project |
| :--- | :--- | :--- | :--- |
| **Realm Roles (Global)** | Simple to configure in Keycloak | Do not express tenant boundaries; high IDOR risk if used alone | Documentation baseline only (`Owner`, `Manager`, `Operator`) |
| **Client Roles (`vitrine-plural-api`)** | Scoped to the specific API | Still require an organization claim for multi-tenancy | Mapped in `realm-export.json` (`org-owner`, `org-manager`, `org-operator`) |
| **Resource/Scope Policies (Authorization Services)** | Exact granularity (`catalog-product:edit-description` vs `product-price:update`) | Higher policy-catalog and UMA/RPT evaluation complexity | Primary authorization model in the backend and Keycloak |

## 2. Stateless JWT Verification vs. Stateful Database Check

- **Stateless JWT only:** Ultra-low latency, but a member revoked by the `Owner` continues operating until the token's `exp` (e.g., 15 minutes).
- **Hybrid (JWT + `OrganizationMember.IsActive` in PostgreSQL):** Adds 1 indexed query by `(OrganizationId, Username)`—low cost in B2B—guaranteeing instant revocation and preventing cross-tenant access even if an old token attempts to access the organization.

## 3. Embedded Dev OIDC vs. Mandatory Keycloak

- Keeping an embedded Dev OIDC PKCE endpoint (`Auth:EnableDevOidc=true`) allows running the entire xUnit suite and React UI without Docker in seconds. In production, `Auth:EnableDevOidc` must be set to `false`, accepting exclusively tokens signed by Keycloak (`Auth:Authority`).
