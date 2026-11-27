import type {
  AppPermission,
  RoleCode,
  RolePermissions,
  TeamMemberAccount,
  VerifiedJwtMetadata,
} from '../types/security';

const JWT_STORAGE_KEY = 'ipv_entra_jwt';
const PKCE_VERIFIER_KEY = 'ipv_msal_pkce_verifier';
const PKCE_STATE_KEY = 'ipv_msal_pkce_state';
const PKCE_NONCE_KEY = 'ipv_msal_oidc_nonce';
const PKCE_SCOPE_KEY = 'ipv_msal_requested_scope';
const PKCE_TENANT_KEY = 'ipv_msal_tenant_id';
const PKCE_CLIENT_KEY = 'ipv_msal_client_id';

export interface DecodedEntraClaims {
  aud?: string | string[];
  iss?: string;
  oid?: string;
  sub?: string;
  name?: string;
  preferred_username?: string;
  upn?: string;
  email?: string;
  tid?: string;
  roles?: string[];
  scp?: string;
  iat?: number;
  exp?: number;
  nonce?: string;
}

export class EntraAuthHttpError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Record<string, unknown>
  ) {
    super(message);
    this.name = 'EntraAuthHttpError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export interface EntraAuthResult {
  jwt: string;
  claims: DecodedEntraClaims;
  appRole: RoleCode | null;
  account: TeamMemberAccount;
  tokenValidation?: VerifiedJwtMetadata;
}

const ROLE_METADATA: Record<
  RoleCode,
  {
    label: string;
    avatarBg: string;
    acceptedValues: readonly string[];
    grantedPermissions: readonly AppPermission[];
    permissions: RolePermissions;
  }
> = {
  Administrador_Global: {
    label: 'Administrador Global',
    avatarBg: '0284c7',
    acceptedValues: [
      'administrador_global',
      'admin',
      'global_admin',
      'globaladmin',
      'global administrator',
      'administrator',
      'administrador',
    ],
    grantedPermissions: [
      'dashboard:read',
      'scan:execute',
      'audit:read',
      'remediation:execute',
      'modules:manage',
      'tenant:test',
    ],
    permissions: {
      canViewDashboard: true,
      canViewAuditLogs: true,
      canExecuteRemediation: true,
      canManageModulesAndRoles: true,
    },
  },
  Administrador_Remediacion: {
    label: 'Admin Remediación',
    avatarBg: '2563eb',
    acceptedValues: [
      'administrador_remediacion',
      'admin_remediacion',
      'remediacion',
      'remediation_admin',
      'remediation',
      'operador_remediacion',
    ],
    grantedPermissions: [
      'dashboard:read',
      'scan:execute',
      'audit:read',
      'remediation:execute',
    ],
    permissions: {
      canViewDashboard: true,
      canViewAuditLogs: true,
      canExecuteRemediation: true,
      canManageModulesAndRoles: false,
    },
  },
  Auditor_Lectura: {
    label: 'Auditor Lectura',
    avatarBg: '475569',
    acceptedValues: [
      'auditor_lectura',
      'auditor',
      'lectura',
      'reader',
      'security_reader',
      'auditor_seguridad',
    ],
    grantedPermissions: ['dashboard:read', 'scan:execute', 'audit:read'],
    permissions: {
      canViewDashboard: true,
      canViewAuditLogs: true,
      canExecuteRemediation: false,
      canManageModulesAndRoles: false,
    },
  },
};

function base64UrlEncode(buffer: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < buffer.byteLength; i++) {
    binary += String.fromCharCode(buffer[i]);
  }
  return window
    .btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

function generateRandomBase64Url(byteLength = 24): string {
  const randomBytes = new Uint8Array(byteLength);
  window.crypto.getRandomValues(randomBytes);
  return base64UrlEncode(randomBytes);
}

async function generatePkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = generateRandomBase64Url(32);
  const encoder = new TextEncoder();
  const data = encoder.encode(verifier);
  const digest = await window.crypto.subtle.digest('SHA-256', data);
  const challenge = base64UrlEncode(new Uint8Array(digest));
  return { verifier, challenge };
}

function getInitialsFromFullName(fullName: string): string {
  const parts = fullName.trim().split(/\s+/);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return fullName.slice(0, 2).toUpperCase() || 'ID';
}

/**
 * Decodifica únicamente para inspección visual en cliente.
 * NUNCA se usa como sustituto de la verificación criptográfica JWKS en el Backend.
 */
export function decodeEntraJwt(token: string): DecodedEntraClaims | null {
  try {
    const parts = token.trim().split('.');
    if (parts.length !== 3) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '=');
    const jsonPayload = decodeURIComponent(
      window
        .atob(padded)
        .split('')
        .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
    return JSON.parse(jsonPayload) as DecodedEntraClaims;
  } catch {
    return null;
  }
}

/**
 * Resuelve el Rol de Aplicación exclusivamente a partir del arreglo `roles` del JWT.
 * Respeta la jerarquía: Administrador_Global > Administrador_Remediacion > Auditor_Lectura.
 */
export function resolveAppRoleFromJwtRoles(rawRoles?: unknown): RoleCode | null {
  if (!Array.isArray(rawRoles)) {
    return null;
  }
  const normalized = rawRoles
    .filter((r): r is string => typeof r === 'string')
    .map((r) => r.trim().toLowerCase())
    .filter(Boolean);

  if (normalized.length === 0) {
    return null;
  }

  const orderedRoles: RoleCode[] = [
    'Administrador_Global',
    'Administrador_Remediacion',
    'Auditor_Lectura',
  ];

  for (const roleCode of orderedRoles) {
    const meta = ROLE_METADATA[roleCode];
    if (meta.acceptedValues.some((val) => normalized.includes(val))) {
      return roleCode;
    }
  }

  return null;
}

export function buildTeamAccountFromVerifiedBackend(
  backendUser: {
    oid: string;
    upn: string;
    name: string;
    tenantId: string;
    roles: string[];
    scopes?: string[];
    appRole: RoleCode;
    roleLabel?: string;
    permissions?: AppPermission[];
    permissionFlags?: RolePermissions;
  },
  tokenValidation?: VerifiedJwtMetadata,
  decodedClaims?: DecodedEntraClaims | null
): TeamMemberAccount {
  const roleCode = backendUser.appRole;
  const meta = ROLE_METADATA[roleCode] || ROLE_METADATA.Auditor_Lectura;
  const fullName = backendUser.name || backendUser.upn.split('@')[0];
  const rawScopesFromJwt =
    typeof decodedClaims?.scp === 'string'
      ? decodedClaims.scp.split(' ').map((s) => s.trim()).filter(Boolean)
      : backendUser.scopes || [];
  const rawRolesFromJwt = Array.isArray(decodedClaims?.roles)
    ? decodedClaims.roles
    : backendUser.roles;

  return {
    id: backendUser.oid,
    fullName,
    shortName: fullName,
    email: backendUser.upn,
    roleCode,
    roleLabel: backendUser.roleLabel || meta.label,
    avatarBg: meta.avatarBg,
    initials: getInitialsFromFullName(fullName),
    scopes: backendUser.roles.length > 0 ? backendUser.roles : [roleCode],
    grantedPermissions:
      backendUser.permissions && backendUser.permissions.length > 0
        ? backendUser.permissions
        : [...meta.grantedPermissions],
    description:
      'Sesión verificada criptográficamente en Backend mediante JWKS (RS256), Emisor (iss), Receptor (aud) y App Roles de Entra ID.',
    permissions: backendUser.permissionFlags || { ...meta.permissions },
    tokenValidation,
    jwtRuntime: {
      exp: decodedClaims?.exp,
      iat: decodedClaims?.iat,
      roles: rawRolesFromJwt,
      scopes: rawScopesFromJwt,
      tid: decodedClaims?.tid || backendUser.tenantId,
      oid: decodedClaims?.oid || backendUser.oid,
    },
  };
}

export function saveEntraJwtSession(token: string): void {
  try {
    window.sessionStorage.setItem(JWT_STORAGE_KEY, token.trim());
  } catch (err) {
    console.error('Error guardando JWT en sessionStorage:', err);
  }
}

export function getSavedEntraJwt(): string | null {
  try {
    return window.sessionStorage.getItem(JWT_STORAGE_KEY);
  } catch {
    return null;
  }
}

function clearTransientPkceParams(): void {
  try {
    window.sessionStorage.removeItem(PKCE_VERIFIER_KEY);
    window.sessionStorage.removeItem(PKCE_STATE_KEY);
    window.sessionStorage.removeItem(PKCE_NONCE_KEY);
    window.sessionStorage.removeItem(PKCE_SCOPE_KEY);
  } catch {
    // ignore
  }
}

export function clearEntraJwtSession(): void {
  try {
    window.sessionStorage.removeItem(JWT_STORAGE_KEY);
    clearTransientPkceParams();
  } catch {
    // ignore
  }
}

export async function terminateEntraSessionOnServer(
  apiBaseUrl: string,
  csrfToken: string
): Promise<void> {
  try {
    await fetch(`${apiBaseUrl.replace(/\/+$/, '')}/api/auth/logout`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({}),
    });
  } catch {
    // Cierre local en sessionStorage ya completado
  }
}

/**
 * Valida el token JWT contra los dos middlewares del Backend (`GET /api/auth/me`):
 * 1. `authenticateEntraJwt` (JWKS RS256, iss, tid, aud === CLIENT_ID, exp)
 * 2. `requireAnyAppRole` (App Role válido asignado en el Tenant dentro de `roles`)
 */
export async function verifyJwtSessionWithBackend(
  apiBaseUrl: string,
  rawJwt: string,
  csrfToken: string
): Promise<EntraAuthResult> {
  const cleanJwt = rawJwt.trim().replace(/^Bearer\s+/i, '');
  const decodedClaims = decodeEntraJwt(cleanJwt);

  if (!decodedClaims) {
    throw new EntraAuthHttpError(
      400,
      'MALFORMED_JWT',
      'El token ingresado no tiene una estructura JWT válida (header.payload.signature).'
    );
  }

  const response = await fetch(`${apiBaseUrl.replace(/\/+$/, '')}/api/auth/me`, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${cleanJwt}`,
      'X-Requested-With': 'XMLHttpRequest',
      'X-CSRF-Token': csrfToken,
    },
  });

  const payload = (await response.json().catch(() => ({}))) as {
    status?: string;
    code?: string;
    message?: string;
    details?: Record<string, unknown>;
    user?: {
      oid: string;
      upn: string;
      name: string;
      tenantId: string;
      roles: string[];
      scopes?: string[];
      appRole: RoleCode;
      roleLabel?: string;
      permissions?: AppPermission[];
      permissionFlags?: RolePermissions;
    };
    tokenValidation?: VerifiedJwtMetadata;
  };

  if (!response.ok || !payload.user || !payload.user.appRole) {
    throw new EntraAuthHttpError(
      response.status,
      payload.code || (response.status === 403 ? 'FORBIDDEN_ROLE' : 'UNAUTHORIZED_JWT'),
      payload.message ||
        'El Backend rechazó el token JWT durante la validación criptográfica o de autorización.',
      payload.details
    );
  }

  const account = buildTeamAccountFromVerifiedBackend(
    payload.user,
    payload.tokenValidation,
    decodedClaims
  );

  saveEntraJwtSession(cleanJwt);

  return {
    jwt: cleanJwt,
    claims: decodedClaims,
    appRole: payload.user.appRole,
    account,
    tokenValidation: payload.tokenValidation,
  };
}

/**
 * Inicia el flujo OIDC / OAuth 2.0 Authorization Code + PKCE (S256) + state + nonce
 * contra Microsoft Entra ID solicitando emisión de `access_token` propio para nuestra API
 * (`api://<CLIENT_ID>/access_as_user`) firmado con el JWKS del App Registration.
 */
export async function startEntraMsalLoginRedirect(
  tenantId: string,
  clientId: string
): Promise<void> {
  const cleanTenant = tenantId.trim();
  const cleanClient = clientId.trim();
  const { verifier, challenge } = await generatePkcePair();
  const state = generateRandomBase64Url(20);
  const nonce = generateRandomBase64Url(20);
  const requestedScope = `openid profile email api://${cleanClient}/access_as_user`;

  window.sessionStorage.setItem(PKCE_VERIFIER_KEY, verifier);
  window.sessionStorage.setItem(PKCE_STATE_KEY, state);
  window.sessionStorage.setItem(PKCE_NONCE_KEY, nonce);
  window.sessionStorage.setItem(PKCE_SCOPE_KEY, requestedScope);
  window.sessionStorage.setItem(PKCE_TENANT_KEY, cleanTenant);
  window.sessionStorage.setItem(PKCE_CLIENT_KEY, cleanClient);

  const redirectUri = window.location.origin;
  const params = new URLSearchParams({
    client_id: cleanClient,
    response_type: 'code',
    redirect_uri: redirectUri,
    response_mode: 'query',
    scope: requestedScope,
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'select_account',
  });

  const authorizeUrl = `https://login.microsoftonline.com/${encodeURIComponent(
    cleanTenant
  )}/oauth2/v2.0/authorize?${params.toString()}`;

  window.location.assign(authorizeUrl);
}

function tokenAudienceMatchesClient(
  claims: DecodedEntraClaims | null,
  expectedClientId: string
): boolean {
  if (!claims || !claims.aud) return false;
  const cleanId = expectedClientId.trim().toLowerCase();
  const accepted = [cleanId, `api://${cleanId}`];
  if (typeof claims.aud === 'string') {
    return accepted.includes(claims.aud.trim().toLowerCase());
  }
  if (Array.isArray(claims.aud)) {
    return claims.aud.some(
      (a) => typeof a === 'string' && accepted.includes(a.trim().toLowerCase())
    );
  }
  return false;
}

/**
 * Procesa el retorno desde Microsoft Entra ID (?code=...&state=...),
 * verifica protección anti-CSRF (`state`), intercambia el código por el `access_token`
 * propio de nuestra API (`aud === CLIENT_ID`), y valida firma JWKS + App Roles contra el Backend.
 */
export async function handleEntraRedirectIfPresent(
  apiBaseUrl: string,
  defaultTenantId: string,
  defaultClientId: string,
  csrfToken: string
): Promise<EntraAuthResult | null> {
  const url = new URL(window.location.href);
  const code = url.searchParams.get('code');
  const returnedState = url.searchParams.get('state');
  const errorParam = url.searchParams.get('error');

  if (code || errorParam) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }

  if (errorParam) {
    const savedClient =
      window.sessionStorage.getItem(PKCE_CLIENT_KEY) || defaultClientId;
    clearTransientPkceParams();
    const desc = url.searchParams.get('error_description') || errorParam;
    if (
      desc.includes('AADSTS650053') ||
      desc.includes('AADSTS500011') ||
      errorParam === 'invalid_resource'
    ) {
      throw new Error(
        `Falta exponer el scope de la API en Azure Portal (App registrations -> Expose an API): cree el scope "api://${savedClient}/access_as_user" y ajuste "requestedAccessTokenVersion": 2 en el Manifiesto. Detalle Entra ID: ${desc}`
      );
    }
    throw new Error(`Microsoft Entra ID rechazó el inicio de sesión: ${desc}`);
  }

  if (!code) {
    return null;
  }

  const expectedState = window.sessionStorage.getItem(PKCE_STATE_KEY) || '';
  const expectedNonce = window.sessionStorage.getItem(PKCE_NONCE_KEY) || '';
  const verifier = window.sessionStorage.getItem(PKCE_VERIFIER_KEY) || '';
  const tenantId =
    window.sessionStorage.getItem(PKCE_TENANT_KEY) || defaultTenantId;
  const clientId =
    window.sessionStorage.getItem(PKCE_CLIENT_KEY) || defaultClientId;
  const requestedScope =
    window.sessionStorage.getItem(PKCE_SCOPE_KEY) ||
    `openid profile email api://${clientId}/access_as_user`;

  clearTransientPkceParams();

  // Validación estricta de parámetro OAuth `state` contra ataques Login CSRF
  if (!expectedState || !returnedState || returnedState !== expectedState) {
    throw new EntraAuthHttpError(
      401,
      'INVALID_OAUTH_STATE',
      'Validación de seguridad fallida: El parámetro OAuth "state" no coincide con la solicitud iniciada (posible intento CSRF o sesión expirada).'
    );
  }

  let candidateJwt = '';

  // 1. Intercambio servidor-a-servidor en Backend (incluye CLIENT_SECRET + validación JWKS inmediata)
  try {
    const backendRes = await fetch(
      `${apiBaseUrl.replace(/\/+$/, '')}/api/auth/exchange-code`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'XMLHttpRequest',
          'X-CSRF-Token': csrfToken,
        },
        body: JSON.stringify({
          code,
          codeVerifier: verifier,
          redirectUri: window.location.origin,
          scope: requestedScope,
        }),
      }
    );

    if (backendRes.ok) {
      const bData = (await backendRes.json()) as {
        jwt?: string;
        accessToken?: string;
        idToken?: string;
      };
      const tokenFromBackend = bData.jwt || bData.accessToken || bData.idToken || '';
      if (tokenFromBackend.trim()) {
        candidateJwt = tokenFromBackend.trim();
      }
    } else {
      const errJson = await backendRes.json().catch(() => ({}));
      console.warn('Aviso en /api/auth/exchange-code:', errJson);
    }
  } catch (backendErr) {
    console.warn(
      'No se pudo completar intercambio vía /api/auth/exchange-code, intentando flujo SPA PKCE directo:',
      backendErr
    );
  }

  // 2. Fallback PKCE directo si el App Registration está registrado como SPA público
  if (!candidateJwt) {
    const tokenEndpoint = `https://login.microsoftonline.com/${encodeURIComponent(
      tenantId
    )}/oauth2/v2.0/token`;

    const body = new URLSearchParams({
      client_id: clientId,
      scope: requestedScope,
      code,
      redirect_uri: window.location.origin,
      grant_type: 'authorization_code',
      code_verifier: verifier,
    });

    const response = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: body.toString(),
    });

    const data = (await response.json()) as {
      id_token?: string;
      access_token?: string;
      error?: string;
      error_description?: string;
    };

    if (!response.ok || (!data.id_token && !data.access_token)) {
      throw new Error(
        data.error_description ||
          data.error ||
          'No se pudo intercambiar el código de autorización con Microsoft Entra ID.'
      );
    }

    // Priorizamos el `access_token` propio emitido para nuestra API (`aud === CLIENT_ID`)
    const accessClaims = data.access_token ? decodeEntraJwt(data.access_token) : null;
    const idClaims = data.id_token ? decodeEntraJwt(data.id_token) : null;

    if (data.access_token && tokenAudienceMatchesClient(accessClaims, clientId)) {
      candidateJwt = data.access_token;
    } else if (data.id_token && tokenAudienceMatchesClient(idClaims, clientId)) {
      candidateJwt = data.id_token;
    } else {
      candidateJwt = data.access_token || data.id_token || '';
    }
  }

  if (!candidateJwt) {
    throw new Error('Microsoft Entra ID no retornó un token JWT válido para esta aplicación.');
  }

  // Verificar coincidencia de nonce OIDC si es un id_token que lo incluye
  const decodedCandidate = decodeEntraJwt(candidateJwt);
  if (
    expectedNonce &&
    decodedCandidate?.nonce &&
    decodedCandidate.nonce !== expectedNonce
  ) {
    throw new EntraAuthHttpError(
      401,
      'INVALID_OIDC_NONCE',
      'El claim "nonce" del token OIDC no coincide con la sesión iniciada (protección anti-replay).'
    );
  }

  // 3. Verificación obligatoria en Backend: Middleware Autenticación (JWKS + iss + aud) + Middleware Autorización (App Roles)
  return verifyJwtSessionWithBackend(apiBaseUrl, candidateJwt, csrfToken);
}
