import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ApiError,
  createOrganization,
  createProduct,
  fetchAuditLogs,
  fetchCredentials,
  fetchOrders,
  fetchOrgUsers,
  fetchPersonas,
  fetchProducts,
  inviteOrgUser,
  loginWithPkce,
  revokeOrgUser,
  rotateCredential,
  updateProductDescription,
  updateProductPrice,
  verifyIntegrationKey
} from './api';
import { decodeJwtPayload } from './pkce';
import type {
  CredentialMetadata,
  Order,
  OrganizationMember,
  Persona,
  Product,
  SecurityAuditLog,
  TenantRole,
  TokenSession
} from './types';

type ActiveTab = 'catalog' | 'team' | 'credentials' | 'audit' | 'pkce';

const KNOWN_TENANTS = ['org-plural-norte', 'org-plural-sul'];

function roleBadgeClass(role: TenantRole): string {
  if (role === 'Owner') return 'badge badge-owner';
  if (role === 'Manager') return 'badge badge-manager';
  return 'badge badge-operator';
}

export default function App() {
  const [personas, setPersonas] = useState<Persona[]>([]);
  const [session, setSession] = useState<TokenSession | null>(null);
  const [targetOrgId, setTargetOrgId] = useState<string>('org-plural-norte');
  const [bypassUiGuard, setBypassUiGuard] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<ActiveTab>('catalog');

  const [products, setProducts] = useState<Product[]>([]);
  const [orders, setOrders] = useState<Order[]>([]);
  const [members, setMembers] = useState<OrganizationMember[]>([]);
  const [credentials, setCredentials] = useState<CredentialMetadata[]>([]);
  const [auditLogs, setAuditLogs] = useState<SecurityAuditLog[]>([]);

  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Form states
  const [descEdits, setDescEdits] = useState<Record<string, string>>({});
  const [priceEdits, setPriceEdits] = useState<Record<string, string>>({});
  const [newSku, setNewSku] = useState('');
  const [newName, setNewName] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [newPrice, setNewPrice] = useState('199.90');

  const [inviteUsername, setInviteUsername] = useState('');
  const [inviteDisplayName, setInviteDisplayName] = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<TenantRole>('Operator');

  const [newOrgId, setNewOrgId] = useState('');
  const [newOrgName, setNewOrgName] = useState('');

  const [latestRotatedSecret, setLatestRotatedSecret] = useState<string>('');
  const [previousSecretForTest, setPreviousSecretForTest] = useState<string>('');
  const [keyTestInput, setKeyTestInput] = useState<string>('');

  const hasPermission = useCallback(
    (perm: string) => {
      if (bypassUiGuard) return true;
      return session?.permissions.includes(perm) ?? false;
    },
    [bypassUiGuard, session]
  );

  const loadWorkspaceData = useCallback(async (tok: TokenSession, orgId: string) => {
    try {
      const [prods, ords] = await Promise.all([
        fetchProducts(tok.accessToken, orgId),
        fetchOrders(tok.accessToken, orgId)
      ]);
      setProducts(prods);
      setOrders(ords);
      setDescEdits(Object.fromEntries(prods.map((p) => [p.id, p.description])));
      setPriceEdits(Object.fromEntries(prods.map((p) => [p.id, p.price.toFixed(2)])));

      if (tok.permissions.includes('org-users:read')) {
        setMembers(await fetchOrgUsers(tok.accessToken, orgId));
      } else {
        setMembers([]);
      }

      if (tok.permissions.includes('org-credentials:read')) {
        setCredentials(await fetchCredentials(tok.accessToken, orgId));
      } else {
        setCredentials([]);
      }

      if (tok.permissions.includes('org-audit:read')) {
        setAuditLogs(await fetchAuditLogs(tok.accessToken, orgId));
      } else {
        setAuditLogs([]);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setFeedback({ kind: 'err', text: `HTTP ${err.status}: ${err.message}` });
      }
    }
  }, []);

  const handleSelectPersona = useCallback(
    async (persona: Persona) => {
      setFeedback(null);
      try {
        const tok = await loginWithPkce(persona, false);
        setSession(tok);
        setTargetOrgId(tok.organizationId);
        await loadWorkspaceData(tok, tok.organizationId);
        setFeedback({
          kind: 'ok',
          text: `Autenticado via OIDC Authorization Code + PKCE (S256) como ${persona.displayName} (${persona.role} em ${persona.organizationId}).`
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Falha no fluxo PKCE';
        setFeedback({ kind: 'err', text: msg });
      }
    },
    [loadWorkspaceData]
  );

  useEffect(() => {
    fetchPersonas()
      .then((list) => {
        setPersonas(list);
        if (list.length > 0) {
          void handleSelectPersona(list[0]);
        }
      })
      .catch((err) => {
        setFeedback({ kind: 'err', text: `Erro ao carregar personas: ${String(err)}` });
      });
  }, [handleSelectPersona]);

  const decodedAccessClaims = useMemo(
    () => (session ? decodeJwtPayload(session.accessToken) : null),
    [session]
  );

  async function runAction(label: string, fn: () => Promise<void>) {
    setFeedback(null);
    try {
      await fn();
      setFeedback({ kind: 'ok', text: `${label}: operação permitida pelo backend.` });
      if (session) {
        await loadWorkspaceData(session, session.organizationId);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setFeedback({
          kind: 'err',
          text: `${label} bloqueado pelo backend — HTTP ${err.status}: ${err.message}`
        });
        if (session && session.permissions.includes('org-audit:read')) {
          setAuditLogs(await fetchAuditLogs(session.accessToken, session.organizationId).catch(() => []));
        }
      } else {
        setFeedback({ kind: 'err', text: String(err) });
      }
    }
  }

  return (
    <div className="layout">
      <header className="topbar">
        <div>
          <h1>B2B Vitrine Plural — Autorização Multi-Tenant & Keycloak 26</h1>
          <p>
            OIDC Authorization Code + PKCE (S256), isolamento organizacional anti-IDOR, delegação de papéis e rotação de credenciais
          </p>
        </div>
        {session && (
          <div style={{ textAlign: 'right' }}>
            <div>
              <strong>{session.displayName}</strong>{' '}
              <span className={roleBadgeClass(session.role)}>{session.role}</span>
            </div>
            <div style={{ fontSize: '0.82rem', color: '#cbd5e1' }}>
              Org do Token: <code>{session.organizationId}</code> | Alvo atual: <code>{targetOrgId}</code>
            </div>
          </div>
        )}
      </header>

      <section className="card">
        <div className="controls-row" style={{ justifyContent: 'space-between', marginBottom: 12 }}>
          <h2 style={{ margin: 0 }}>1. Troca de Persona (Login OIDC + PKCE S256)</h2>
          <label className="controls-row" style={{ fontSize: '0.86rem', cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={bypassUiGuard}
              onChange={(e) => setBypassUiGuard(e.target.checked)}
            />
            <strong>Bypass UI Guard</strong> (habilita botões restritos e troca de tenant alvo para provar enforcement no backend)
          </label>
        </div>

        <div className="persona-grid">
          {personas.map((p) => {
            const isActive = session?.username === p.username && session?.organizationId === p.organizationId;
            return (
              <button
                key={`${p.organizationId}-${p.username}`}
                type="button"
                className={`persona-btn ${isActive ? 'active' : ''}`}
                onClick={() => void handleSelectPersona(p)}
              >
                <div className="controls-row" style={{ justifyContent: 'space-between' }}>
                  <strong>{p.displayName}</strong>
                  <span className={roleBadgeClass(p.role)}>{p.role}</span>
                </div>
                <div style={{ fontSize: '0.8rem', color: '#486581', marginTop: 4 }}>
                  <code>{p.username}</code> • <code>{p.organizationId}</code>
                </div>
              </button>
            );
          })}
        </div>

        {bypassUiGuard && session && (
          <div className="banner banner-warn" style={{ marginTop: 12, marginBottom: 0 }}>
            <strong>Modo Teste de Segurança Ativo:</strong> A interface liberou controles não autorizados.
            Selecione o tenant alvo da requisição:{' '}
            <select
              value={targetOrgId}
              onChange={(e) => setTargetOrgId(e.target.value)}
              style={{ marginLeft: 8 }}
            >
              {KNOWN_TENANTS.map((org) => (
                <option key={org} value={org}>
                  {org} {org === session.organizationId ? '(Sua Org)' : '(Outra Org — Teste IDOR!)'}
                </option>
              ))}
            </select>
            <button
              type="button"
              className="btn btn-danger"
              style={{ marginLeft: 10 }}
              onClick={() =>
                void runAction(`Consulta cruzada em ${targetOrgId}`, async () => {
                  await fetchProducts(session.accessToken, targetOrgId);
                })
              }
            >
              Testar Leitura de SKUs em {targetOrgId}
            </button>
          </div>
        )}
      </section>

      {feedback && (
        <div className={`banner ${feedback.kind === 'ok' ? 'banner-ok' : 'banner-err'}`}>
          {feedback.text}
        </div>
      )}

      <div className="tabs">
        <button type="button" className={`tab-btn ${activeTab === 'catalog' ? 'active' : ''}`} onClick={() => setActiveTab('catalog')}>
          Catálogo & Pedidos
        </button>
        <button type="button" className={`tab-btn ${activeTab === 'team' ? 'active' : ''}`} onClick={() => setActiveTab('team')}>
          Equipe Delegada & Orgs
        </button>
        <button type="button" className={`tab-btn ${activeTab === 'credentials' ? 'active' : ''}`} onClick={() => setActiveTab('credentials')}>
          Rotação de Credenciais
        </button>
        <button type="button" className={`tab-btn ${activeTab === 'audit' ? 'active' : ''}`} onClick={() => setActiveTab('audit')}>
          Auditoria de Segurança ({auditLogs.length})
        </button>
        <button type="button" className={`tab-btn ${activeTab === 'pkce' ? 'active' : ''}`} onClick={() => setActiveTab('pkce')}>
          Inspeção PKCE & JWT
        </button>
      </div>

      {activeTab === 'catalog' && session && (
        <div className="grid-2">
          <section className="card">
            <h2>Produtos de {targetOrgId}</h2>
            <table>
              <thead>
                <tr>
                  <th>SKU / Produto</th>
                  <th>Descrição (Operator+)</th>
                  <th>Preço BRL (Manager+)</th>
                </tr>
              </thead>
              <tbody>
                {products.map((prod) => (
                  <tr key={prod.id}>
                    <td>
                      <strong>{prod.sku}</strong>
                      <div>{prod.name}</div>
                      <small style={{ color: '#627d98' }}>Atualizado por: {prod.updatedBy}</small>
                    </td>
                    <td>
                      <input
                        className="input"
                        style={{ width: '100%', marginBottom: 6 }}
                        value={descEdits[prod.id] ?? prod.description}
                        onChange={(e) => setDescEdits({ ...descEdits, [prod.id]: e.target.value })}
                      />
                      <button
                        type="button"
                        className="btn"
                        disabled={!hasPermission('catalog-product:edit-description')}
                        onClick={() =>
                          void runAction(`Editar descrição (${prod.sku})`, async () => {
                            await updateProductDescription(
                              session.accessToken,
                              targetOrgId,
                              prod.id,
                              descEdits[prod.id] ?? prod.description
                            );
                          })
                        }
                      >
                        Salvar Descrição
                      </button>
                    </td>
                    <td>
                      <input
                        className="input"
                        style={{ width: 95, marginBottom: 6 }}
                        value={priceEdits[prod.id] ?? prod.price.toFixed(2)}
                        onChange={(e) => setPriceEdits({ ...priceEdits, [prod.id]: e.target.value })}
                      />
                      <button
                        type="button"
                        className="btn"
                        disabled={!hasPermission('product-price:update')}
                        onClick={() =>
                          void runAction(`Alterar preço (${prod.sku})`, async () => {
                            await updateProductPrice(
                              session.accessToken,
                              targetOrgId,
                              prod.id,
                              Number(priceEdits[prod.id])
                            );
                          })
                        }
                      >
                        Alterar Preço
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <hr style={{ margin: '16px 0', borderColor: '#e2e8f0' }} />
            <h3>Cadastrar Novo Produto (Owner / Manager)</h3>
            <div className="controls-row">
              <input className="input" placeholder="SKU" value={newSku} onChange={(e) => setNewSku(e.target.value)} />
              <input className="input" placeholder="Nome" value={newName} onChange={(e) => setNewName(e.target.value)} />
              <input className="input" placeholder="Descrição" value={newDesc} onChange={(e) => setNewDesc(e.target.value)} />
              <input className="input" style={{ width: 90 }} placeholder="Preço" value={newPrice} onChange={(e) => setNewPrice(e.target.value)} />
              <button
                type="button"
                className="btn"
                disabled={!hasPermission('catalog-product:write')}
                onClick={() =>
                  void runAction('Criar produto', async () => {
                    await createProduct(session.accessToken, targetOrgId, {
                      sku: newSku || `SKU-${Date.now().toString().slice(-4)}`,
                      name: newName || 'Switch Gerenciável B2B',
                      description: newDesc || 'Equipamento corporativo para revenda.',
                      price: Number(newPrice) || 499.9,
                      stockQuantity: 15
                    });
                    setNewSku('');
                    setNewName('');
                    setNewDesc('');
                  })
                }
              >
                Criar Produto
              </button>
            </div>
          </section>

          <section className="card">
            <h2>Pedidos B2B de {session.organizationId}</h2>
            <table>
              <thead>
                <tr>
                  <th>Pedido</th>
                  <th>Comprador</th>
                  <th>Total</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {orders.map((o) => (
                  <tr key={o.id}>
                    <td><code>{o.orderNumber}</code></td>
                    <td>{o.buyerCompany}</td>
                    <td>R$ {o.totalAmount.toFixed(2)}</td>
                    <td>{o.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>
      )}

      {activeTab === 'team' && session && (
        <div className="grid-2">
          <section className="card">
            <h2>Equipe Delegada ({targetOrgId})</h2>
            <p style={{ fontSize: '0.84rem', color: '#486581' }}>
              Apenas <strong>Owner</strong> possui escopos <code>org-users:read/invite/remove</code> na própria organização.
            </p>
            <div className="controls-row" style={{ marginBottom: 12 }}>
              <input className="input" placeholder="username (ex: joao.norte)" value={inviteUsername} onChange={(e) => setInviteUsername(e.target.value)} />
              <input className="input" placeholder="Nome completo" value={inviteDisplayName} onChange={(e) => setInviteDisplayName(e.target.value)} />
              <input className="input" placeholder="E-mail" value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} />
              <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value as TenantRole)}>
                <option value="Manager">Manager</option>
                <option value="Operator">Operator</option>
              </select>
              <button
                type="button"
                className="btn"
                disabled={!hasPermission('org-users:invite')}
                onClick={() =>
                  void runAction(`Convidar ${inviteRole} em ${targetOrgId}`, async () => {
                    await inviteOrgUser(session.accessToken, targetOrgId, {
                      username: inviteUsername || `op.${Date.now().toString().slice(-4)}`,
                      displayName: inviteDisplayName || 'Novo Integrante',
                      email: inviteEmail || 'integrante@vitrineplural.example',
                      role: inviteRole
                    });
                    setInviteUsername('');
                    setInviteDisplayName('');
                    setInviteEmail('');
                    setPersonas(await fetchPersonas());
                  })
                }
              >
                Cadastrar Usuário
              </button>
            </div>

            <table>
              <thead>
                <tr>
                  <th>Usuário</th>
                  <th>Papel</th>
                  <th>Convidado por</th>
                  <th>Ação</th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id}>
                    <td>
                      <strong>{m.displayName}</strong>
                      <div><code>{m.username}</code></div>
                    </td>
                    <td><span className={roleBadgeClass(m.role)}>{m.role}</span></td>
                    <td><code>{m.invitedBy}</code></td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={!hasPermission('org-users:remove') || m.username === session.username}
                        onClick={() =>
                          void runAction(`Revogar ${m.username}`, async () => {
                            await revokeOrgUser(session.accessToken, targetOrgId, m.id);
                            setPersonas(await fetchPersonas());
                          })
                        }
                      >
                        Revogar
                      </button>
                    </td>
                  </tr>
                ))}
                {members.length === 0 && (
                  <tr>
                    <td colSpan={4} style={{ color: '#627d98' }}>
                      Sem permissão de leitura da equipe (ou lista indisponível para este papel).
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </section>

          <section className="card">
            <h2>Cadastrar Nova Organização Fictícia</h2>
            <div className="controls-row">
              <input className="input" placeholder="slug (ex: org-plural-leste)" value={newOrgId} onChange={(e) => setNewOrgId(e.target.value)} />
              <input className="input" placeholder="Razão Social" value={newOrgName} onChange={(e) => setNewOrgName(e.target.value)} />
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void runAction('Criar organização', async () => {
                    const slug = newOrgId || `org-plural-${Date.now().toString().slice(-4)}`;
                    await createOrganization(session.accessToken, {
                      id: slug,
                      displayName: newOrgName || 'Nova Distribuidora B2B',
                      taxId: '45.123.789/0001-55',
                      domain: `${slug}.vitrineplural.example`
                    });
                    setNewOrgId('');
                    setNewOrgName('');
                    setPersonas(await fetchPersonas());
                  })
                }
              >
                Criar Organização
              </button>
            </div>
          </section>
        </div>
      )}

      {activeTab === 'credentials' && session && (
        <section className="card">
          <div className="controls-row" style={{ justifyContent: 'space-between', marginBottom: 12 }}>
            <h2 style={{ margin: 0 }}>Credenciais de Integração ({targetOrgId})</h2>
            <button
              type="button"
              className="btn"
              disabled={!hasPermission('org-credentials:rotate')}
              onClick={() =>
                void runAction(`Rotacionar credencial de ${targetOrgId}`, async () => {
                  if (latestRotatedSecret) {
                    setPreviousSecretForTest(latestRotatedSecret);
                  }
                  const rotated = await rotateCredential(session.accessToken, targetOrgId);
                  setLatestRotatedSecret(rotated.plaintextSecret);
                  setKeyTestInput(rotated.plaintextSecret);
                })
              }
            >
              Rotacionar Credencial (Revogar Anterior)
            </button>
          </div>

          {latestRotatedSecret && (
            <div className="banner banner-ok">
              <strong>Novo segredo gerado (exibido uma única vez):</strong>{' '}
              <code>{latestRotatedSecret}</code>
              {previousSecretForTest && (
                <div style={{ marginTop: 6 }}>
                  Segredo anterior revogado para teste:{' '}
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => setKeyTestInput(previousSecretForTest)}
                  >
                    Carregar Segredo Antigo
                  </button>
                </div>
              )}
            </div>
          )}

          <div className="controls-row" style={{ marginBottom: 14 }}>
            <input
              className="input"
              style={{ minWidth: 360 }}
              placeholder="Cole um X-Org-Api-Key para validar"
              value={keyTestInput}
              onChange={(e) => setKeyTestInput(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() =>
                void runAction('Validar X-Org-Api-Key', async () => {
                  const res = await verifyIntegrationKey(keyTestInput);
                  setFeedback({
                    kind: 'ok',
                    text: `Chave válida para ${res.organizationId} (v${res.version}, keyId=${res.keyId}).`
                  });
                })
              }
            >
              Testar Chave de Integração
            </button>
          </div>

          <table>
            <thead>
              <tr>
                <th>Versão</th>
                <th>Key ID</th>
                <th>Prefixo</th>
                <th>Status</th>
                <th>Criada por</th>
              </tr>
            </thead>
            <tbody>
              {credentials.map((c) => (
                <tr key={c.id}>
                  <td>v{c.version}</td>
                  <td><code>{c.keyId}</code></td>
                  <td><code>{c.keyPrefix}</code></td>
                  <td>
                    <span className={`badge ${c.isActive ? 'badge-allow' : 'badge-deny'}`}>
                      {c.isActive ? 'Ativa' : 'Revogada'}
                    </span>
                  </td>
                  <td>{c.createdBy}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {activeTab === 'audit' && session && (
        <section className="card">
          <h2>Trilha de Auditoria de Segurança ({session.organizationId})</h2>
          <table>
            <thead>
              <tr>
                <th>Decisão</th>
                <th>Ação</th>
                <th>Ator</th>
                <th>Recurso / Escopo</th>
                <th>Motivo</th>
                <th>TraceId</th>
              </tr>
            </thead>
            <tbody>
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td>
                    <span className={`badge ${log.decision === 'Allow' ? 'badge-allow' : 'badge-deny'}`}>
                      {log.decision}
                    </span>
                  </td>
                  <td><code>{log.action}</code></td>
                  <td>
                    <code>{log.actorUsername}</code> ({log.actorRole})
                  </td>
                  <td><code>{log.resource}:{log.scope}</code></td>
                  <td>{log.reason}</td>
                  <td><code>{log.traceId}</code></td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ color: '#627d98' }}>
                    Este papel não possui permissão <code>org-audit:read</code> para consultar logs.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </section>
      )}

      {activeTab === 'pkce' && session && (
        <section className="card">
          <h2>Inspeção Authorization Code + PKCE (S256) e Claims OIDC</h2>
          <div className="grid-2">
            <div>
              <p><strong>code_verifier (gerado no navegador):</strong></p>
              <pre>{session.codeVerifier}</pre>
              <p><strong>code_challenge (S256 = BASE64URL(SHA256(verifier))):</strong></p>
              <pre>{session.codeChallenge}</pre>
              <button
                type="button"
                className="btn btn-danger"
                style={{ marginTop: 12 }}
                onClick={async () => {
                  const first = personas[0];
                  if (!first) return;
                  try {
                    await loginWithPkce(first, true);
                  } catch (err) {
                    const msg = err instanceof ApiError ? `HTTP ${err.status}: ${err.message}` : String(err);
                    setFeedback({ kind: 'err', text: `PKCE Adulterado Rejeitado — ${msg}` });
                  }
                }}
              >
                Simular Troca com code_verifier Adulterado
              </button>
            </div>
            <div>
              <p><strong>Claims decodificadas do Access Token JWT:</strong></p>
              <pre>{JSON.stringify(decodedAccessClaims, null, 2)}</pre>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
