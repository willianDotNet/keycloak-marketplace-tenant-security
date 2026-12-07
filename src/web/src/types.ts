export type TenantRole = 'Owner' | 'Manager' | 'Operator';

export interface Persona {
  username: string;
  displayName: string;
  email: string;
  organizationId: string;
  organizationName: string;
  role: TenantRole;
  permissions: string[];
}

export interface TokenSession {
  accessToken: string;
  idToken: string;
  organizationId: string;
  role: TenantRole;
  username: string;
  displayName: string;
  permissions: string[];
  codeVerifier: string;
  codeChallenge: string;
}

export interface OrganizationSummary {
  id: string;
  displayName: string;
  taxId: string;
  domain: string;
  createdAtUtc: string;
  callerRole: TenantRole;
}

export interface Product {
  id: string;
  organizationId: string;
  sku: string;
  name: string;
  description: string;
  price: number;
  currency: string;
  stockQuantity: number;
  updatedBy: string;
  updatedAtUtc: string;
}

export interface Order {
  id: string;
  organizationId: string;
  orderNumber: string;
  buyerCompany: string;
  totalAmount: number;
  status: string;
  createdAtUtc: string;
}

export interface OrganizationMember {
  id: string;
  organizationId: string;
  username: string;
  displayName: string;
  email: string;
  role: TenantRole;
  invitedBy: string;
  isActive: boolean;
  createdAtUtc: string;
}

export interface CredentialMetadata {
  id: string;
  organizationId: string;
  keyId: string;
  keyPrefix: string;
  version: number;
  isActive: boolean;
  createdBy: string;
  createdAtUtc: string;
  revokedAtUtc?: string | null;
  revokedBy?: string | null;
}

export interface RotateCredentialResponse {
  keyId: string;
  keyPrefix: string;
  version: number;
  plaintextSecret: string;
  createdAtUtc: string;
  revokedPreviousCount: number;
}

export interface SecurityAuditLog {
  id: string;
  organizationId: string;
  actorUsername: string;
  actorRole: string;
  action: string;
  resource: string;
  scope: string;
  decision: string;
  reason: string;
  traceId: string;
  occurredAtUtc: string;
}
