# ADR-001: Multi-Tenant Authorization by Organization, Resource/Scope, and PKCE S256

- **Status:** Accepted
- **Date:** 2026-12-07
- **Context:** In the B2B Vitrine Plural marketplace, each merchant must isolate its catalog, orders, team, and integration keys from other merchants, as well as segregate commercial operations (e.g., an operator can edit a SKU description, but not its price or users).

## Decision

1. **Keycloak 26+ Organizations + Authorization Services (Resources and Scopes):** Adopt explicit modeling of organizations (`org-plural-norte`, `org-plural-sul`) and `(resource, scope)` permissions on the `vitrine-plural-api` client, combined with server-side validation in `TenantAuthorizationService` and active membership checking in the database (`OrganizationMember.IsActive`).
2. **Mandatory Authorization Code + PKCE (S256) for public clients:** The SPA (`vitrine-plural-web`) uses `code_challenge_method=S256` and an ephemeral `code_verifier`, eliminating Implicit Flow and any Client Secret in the frontend.
3. **Optional embedded Dev OIDC for zero-Docker / CI execution:** For automated tests and local execution without a Keycloak container, the API exposes `/api/auth/authorize`, `/api/auth/token`, `/.well-known/openid-configuration`, and `/.well-known/jwks.json`, validating PKCE S256 with RS256 signatures, while in Docker Compose the API also accepts tokens issued directly by Keycloak 26.1.

## Alternatives Rejected

1. **Global roles only (simple Realm Roles like `Admin`, `Editor`, `Viewer`):** Rejected because global roles carry no tenant binding (`orgId`). A globally authenticated `Manager` could access `org-plural-sul` resources if the backend did not cross-check the token against the target organization (classic horizontal IDOR vulnerability).
2. **React UI-only restrictions (hiding price and user buttons):** Rejected because any HTTP client or malicious user can call `PATCH /api/orgs/{orgId}/products/{id}/price` directly or tamper with the `{orgId}` route parameter. The **"Bypass UI Guard"** mode in the SPA exists specifically to prove this premise.
3. **Resource Owner Password Credentials (ROPC) or Implicit Flow in the SPA:** Rejected because they violate OAuth 2.1 / modern SPA best practices, exposing credentials to the frontend or tokens in the URL without cryptographic proof of possession (`PKCE`).

## Consequences

- **Positive:** Explicit isolation by `orgId` in both route and token; immediate member revocation via `OrganizationMember.IsActive`; audit trail and OpenTelemetry metrics for IDOR and vertical escalation attempts.
- **Negative / Costs:** Requires keeping members invited via the delegated API synchronized with the identity provider when running in production with a real Keycloak instance (via Admin REST API / Keycloak Organizations API).
