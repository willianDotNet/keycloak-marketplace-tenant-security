# Evolution Plan

1. **Bidirectional synchronization with Keycloak Organizations Admin API:** When onboarding or revoking `Manager`/`Operator` in `POST/DELETE /api/orgs/{orgId}/users`, propagate the invitation and membership directly to the Keycloak Realm via the Admin REST API (`POST /admin/realms/{realm}/organizations/{orgId}/members`).
2. **RPT Token Exchange (UMA 2.0) in a BFF flow:** Introduce a Backend-for-Frontend to exchange the initial Access Token for a Requesting Party Token (RPT) directly at Keycloak Authorization Services' token endpoint (`urn:ietf:params:oauth:grant-type:uma-ticket`).
3. **Fine-Grained Delegated Admin in Keycloak Console:** Allow the `Owner` to access an administrative portal or console filtered exclusively to members of their own organization in Keycloak.
4. **PostgreSQL Row-Level Security (RLS):** Complement EF Core's `Where(x => x.OrganizationId == orgId)` filter with PostgreSQL RLS policies using `SET LOCAL app.current_tenant = '{orgId}'` per transaction.
5. **Step-up Authentication (MFA / WebAuthn) for critical actions:** Require an elevated `acr` claim in the JWT for credential rotation (`org-credentials:rotate`) and member removal.
