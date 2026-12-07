import { deriveCodeChallengeS256, generateCodeVerifier } from './pkce';
import type {
  CredentialMetadata,
  Order,
  OrganizationMember,
  OrganizationSummary,
  Persona,
  Product,
  RotateCredentialResponse,
  SecurityAuditLog,
  TenantRole,
  TokenSession
} from './types';

const API_BASE = import.meta.env.VITE_API_URL ?? '';

export class ApiError extends Error {
  status: number;
  payload: unknown;

  constructor(status: number, message: string, payload?: unknown) {
    super(message);
    this.status = status;
    this.payload = payload;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  token?: string
): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers
  });

  const text = await response.text();
  const parsed = text ? JSON.parse(text) : null;

  if (!response.ok) {
    const msg =
      (parsed && typeof parsed === 'object' && 'message' in parsed && String(parsed.message)) ||
      (parsed && typeof parsed === 'object' && 'error_description' in parsed && String(parsed.error_description)) ||
      `HTTP ${response.status}`;
    throw new ApiError(response.status, msg, parsed);
  }

  return parsed as T;
}

export async function fetchPersonas(): Promise<Persona[]> {
  return requestJson<Persona[]>('/api/auth/personas');
}

export async function loginWithPkce(persona: Persona, tamperVerifier = false): Promise<TokenSession> {
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = await deriveCodeChallengeS256(codeVerifier);
  const redirectUri = `${window.location.origin}/callback`;
  const state = crypto.randomUUID();

  const params = new URLSearchParams({
    client_id: 'vitrine-plural-web',
    redirect_uri: redirectUri,
    response_type: 'code',
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    persona: persona.username,
    scope: 'openid profile email organization',
    state,
    mode: 'json'
  });

  const authResp = await requestJson<{ code: string; state: string }>(
    `/api/auth/authorize?${params.toString()}`
  );

  const verifierToSend = tamperVerifier ? `${codeVerifier}-tampered` : codeVerifier;

  const tokenResp = await requestJson<{
    accessToken: string;
    idToken: string;
    organizationId: string;
    role: TenantRole;
    permissions: string[];
  }>('/api/auth/token', {
    method: 'POST',
    body: JSON.stringify({
      grantType: 'authorization_code',
      code: authResp.code,
      redirectUri,
      clientId: 'vitrine-plural-web',
      codeVerifier: verifierToSend
    })
  });

  return {
    accessToken: tokenResp.accessToken,
    idToken: tokenResp.idToken,
    organizationId: tokenResp.organizationId,
    role: tokenResp.role,
    username: persona.username,
    displayName: persona.displayName,
    permissions: tokenResp.permissions,
    codeVerifier,
    codeChallenge
  };
}

export async function fetchOrganizations(token: string): Promise<OrganizationSummary[]> {
  return requestJson<OrganizationSummary[]>('/api/organizations', {}, token);
}

export async function createOrganization(
  token: string,
  payload: { id: string; displayName: string; taxId: string; domain: string }
): Promise<unknown> {
  return requestJson('/api/organizations', { method: 'POST', body: JSON.stringify(payload) }, token);
}

export async function fetchProducts(token: string, orgId: string): Promise<Product[]> {
  return requestJson<Product[]>(`/api/orgs/${orgId}/products`, {}, token);
}

export async function createProduct(
  token: string,
  orgId: string,
  payload: { sku: string; name: string; description: string; price: number; stockQuantity: number }
): Promise<Product> {
  return requestJson<Product>(
    `/api/orgs/${orgId}/products`,
    { method: 'POST', body: JSON.stringify(payload) },
    token
  );
}

export async function updateProductDescription(
  token: string,
  orgId: string,
  productId: string,
  description: string
): Promise<Product> {
  return requestJson<Product>(
    `/api/orgs/${orgId}/products/${productId}/description`,
    { method: 'PATCH', body: JSON.stringify({ description }) },
    token
  );
}

export async function updateProductPrice(
  token: string,
  orgId: string,
  productId: string,
  price: number
): Promise<Product> {
  return requestJson<Product>(
    `/api/orgs/${orgId}/products/${productId}/price`,
    { method: 'PATCH', body: JSON.stringify({ price }) },
    token
  );
}

export async function fetchOrders(token: string, orgId: string): Promise<Order[]> {
  return requestJson<Order[]>(`/api/orgs/${orgId}/orders`, {}, token);
}

export async function fetchOrgUsers(token: string, orgId: string): Promise<OrganizationMember[]> {
  return requestJson<OrganizationMember[]>(`/api/orgs/${orgId}/users`, {}, token);
}

export async function inviteOrgUser(
  token: string,
  orgId: string,
  payload: { username: string; displayName: string; email: string; role: TenantRole }
): Promise<OrganizationMember> {
  return requestJson<OrganizationMember>(
    `/api/orgs/${orgId}/users`,
    { method: 'POST', body: JSON.stringify(payload) },
    token
  );
}

export async function revokeOrgUser(token: string, orgId: string, memberId: string): Promise<void> {
  await requestJson<void>(`/api/orgs/${orgId}/users/${memberId}`, { method: 'DELETE' }, token);
}

export async function fetchCredentials(token: string, orgId: string): Promise<CredentialMetadata[]> {
  return requestJson<CredentialMetadata[]>(`/api/orgs/${orgId}/credentials`, {}, token);
}

export async function rotateCredential(token: string, orgId: string): Promise<RotateCredentialResponse> {
  return requestJson<RotateCredentialResponse>(
    `/api/orgs/${orgId}/credentials/rotate`,
    { method: 'POST' },
    token
  );
}

export async function verifyIntegrationKey(apiKey: string): Promise<{
  valid: boolean;
  organizationId: string;
  keyId: string;
  version: number;
}> {
  return requestJson('/api/integrations/verify-key', {
    method: 'POST',
    headers: { 'X-Org-Api-Key': apiKey },
    body: JSON.stringify({ apiKey })
  });
}

export async function fetchAuditLogs(token: string, orgId: string): Promise<SecurityAuditLog[]> {
  return requestJson<SecurityAuditLog[]>(`/api/orgs/${orgId}/audit-logs`, {}, token);
}
