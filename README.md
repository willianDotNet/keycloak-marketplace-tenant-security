# keycloak-marketplace-tenant-security — B2B Vitrine Plural

Fictional B2B administration platform for products, orders, delegated teams, and integration credentials on the **Vitrine Plural** marketplace, featuring strict organization-level isolation (multi-tenant), **OIDC Authorization Code + PKCE (S256)** authentication, and fine-grained authorization built with **Keycloak 26+ (Organizations and Authorization Services)** + **.NET 10 Minimal APIs** + **React/TypeScript**.

## Why This Project and These Technologies Were Chosen

The challenge is not merely authenticating users; it is **separating identities, administrative privileges, and authorization over commercial resources**. Keycloak centralizes identity and policies; the .NET API validates every operation and guarantees data isolation per organization; React demonstrates how a multi-permission experience should work without trusting UI-level restrictions. Negative test cases—especially cross-tenant access attempts—demonstrate security maturity. This project dives deep into **multi-tenant authorization and administrative delegation**, setting it apart from the main `commerce-identity-federation` repository, which focuses on provider federation.

---

## Key Implemented Capabilities

- **OIDC Authorization Code + PKCE (`S256`) Authentication**:
  - Full PKCE flow with `code_verifier` and `code_challenge` (`SHA-256` + Base64URL) in the React SPA ([pkce.ts](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/src/web/src/pkce.ts)) and constant-time validation at the `/api/auth/token` endpoint ([DevOidcService.cs](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/src/TenantSecurity.Api/Security/DevOidcService.cs)).
  - Realm export ready for **Keycloak 26.1 (Quarkus)** in [realm-export.json](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/infra/keycloak/realm-export.json) with Organizations (`org-plural-norte`, `org-plural-sul`), public PKCE client (`vitrine-plural-web`), and resource server client (`vitrine-plural-api`) with Authorization Services.
- **Anti-IDOR Multi-Tenant Isolation & Privilege Segregation**:
  - `Owner`: manages catalog, prices, orders, delegated team (`Manager` and `Operator`), and credential rotation within their own organization.
  - `Manager`: creates products, updates descriptions and prices, manages orders, and views the audit trail within their own organization; receives `403 Forbidden` on user administration and credential rotation.
  - `Operator`: views products/orders and edits **descriptions only** (`PATCH /api/orgs/{orgId}/products/{productId}/description`); receives `403 Forbidden` on price changes, SKU creation, team management, and credential rotation.
  - Any attempt to access resources of another organization returns `403 Forbidden` and records an `IDOR_CROSS_TENANT_ATTEMPT` event in the audit log.
- **User Delegation & Organization Registration**:
  - `POST /api/organizations` to create new fictional organizations.
  - `POST/DELETE /api/orgs/{orgId}/users` for the `Owner` to onboard and revoke `Manager` and `Operator` accounts, blocking self-revocation and escalation to `Owner`.
- **Integration Credential Rotation**:
  - `POST /api/orgs/{orgId}/credentials/rotate` generates a new key with a salted PBKDF2-SHA256 hash and atomically revokes previous secrets; `POST /api/integrations/verify-key` rejects revoked keys with `401 Unauthorized` and logs `CREDENTIAL_REJECTED_REVOKED`.
- **Observability (OpenTelemetry + Audit)**:
  - `ActivitySource` and `Meter` in [SecurityTelemetry.cs](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/src/TenantSecurity.Api/Telemetry/SecurityTelemetry.cs) emitting spans (`auth.pkce.authorize`, `auth.pkce.exchange`, `authz.evaluate`) and counters (`authz_decisions_total`, `idor_attempts_total`, `credentials_rotated_total`, `pkce_exchanges_total`).
- **React Frontend + "Bypass UI Guard" Mode**:
  - The SPA adapts buttons to the logged-in role, but includes a **"Bypass UI Guard"** toggle that unlocks restricted buttons and allows targeting another organization to prove that security is enforced in the .NET backend.

---

## Repository Structure

- [keycloak-marketplace-tenant-security.slnx](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/keycloak-marketplace-tenant-security.slnx) — .NET 10 solution
- [Program.cs](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/src/TenantSecurity.Api/Program.cs) — Minimal APIs, dual OIDC/Keycloak authentication, EF Core, and OpenTelemetry
- [App.tsx](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/src/web/src/App.tsx) — React + TypeScript multi-tenant console
- [realm-export.json](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/infra/keycloak/realm-export.json) — Keycloak 26+ export (Organizations + Authorization Services)
- [TenantIsolationAndPrivilegeTests.cs](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/tests/TenantSecurity.Tests/TenantIsolationAndPrivilegeTests.cs) — xUnit tests for IDOR, vertical escalation, delegation, and rotation
- [PostgresTestcontainerTests.cs](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/tests/TenantSecurity.Tests/PostgresTestcontainerTests.cs) — Integration test with `Testcontainers.PostgreSql` (automatically skipped when Docker is unavailable)
- [architecture.md](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/docs/architecture.md), [001-tenant-resource-authz-and-pkce.md](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/docs/adr/001-tenant-resource-authz-and-pkce.md), [trade-offs.md](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/docs/trade-offs.md), [evolution.md](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/docs/evolution.md)

---

## How to Run

### 1. Quick Local Mode (Zero-Docker, EF Core InMemory + Dev OIDC PKCE)

```bash
# Backend (.NET 10)
dotnet run --project src/TenantSecurity.Api

# Frontend (React + Vite) in another terminal
cd src/web
npm install
npm run dev
```

Open `http://localhost:5173`. The API listens by default as configured in `launchSettings`/Kestrel (or pass `--urls http://localhost:5120` to align with the Vite proxy).

### 2. Full Mode with Docker Compose (PostgreSQL 16 + Keycloak 26.1 + API + Web)

```bash
cp .env.example .env
docker compose up --build
```

- Web SPA: `http://localhost:5173`
- API (.NET 10): `http://localhost:5120`
- Keycloak 26.1 Admin: `http://localhost:8080` (`admin` / `admin`, realm `vitrine-plural`)

### 3. Run Automated Tests and Build

```bash
dotnet test
cd src/web && npm run build
```

---

## Explicit Limitations

1. **Embedded Dev OIDC vs. Keycloak Admin API:** The `/api/auth/authorize` and `/api/auth/token` endpoints allow validating PKCE S256 locally and in CI without starting the Keycloak container; however, users invited via `POST /api/orgs/{orgId}/users` are persisted in the application database and are not automatically replicated to Keycloak's internal database in this MVP (see [evolution.md](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/docs/evolution.md)).
2. **Testcontainers PostgreSQL in Docker-less environments:** The test in [PostgresTestcontainerTests.cs](file:///Users/willian/Projetos/CARREIRA/ProJetosToRepo/keycloak-marketplace-tenant-security/tests/TenantSecurity.Tests/PostgresTestcontainerTests.cs) detects Docker daemon availability via `DockerFactAttribute` and marks the case as *Skipped* when no Docker runtime is active.
3. **InMemory database in zero-Docker execution:** When `UseInMemoryDatabase=true`, physical relational foreign-key constraints and PostgreSQL Row-Level Security are not exercised; use `docker compose` or Testcontainers for real PostgreSQL validation.
