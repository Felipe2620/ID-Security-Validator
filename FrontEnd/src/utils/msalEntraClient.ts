import type { TeamMemberAccount } from '../types/security';

const JWT_STORAGE_KEY = 'ipv_entra_jwt';
const PKCE_VERIFIER_KEY = 'ipv_msal_pkce_verifier';
const PKCE_STATE_KEY = 'ipv_msal_pkce_state';
const PKCE_TENANT_KEY = 'ipv_msal_tenant_id';
const PKCE_CLIENT_KEY = 'ipv_msal_client_id';

export interface DecodedEntraClaims {
  oid?: string;
  sub?: string;
  name?: string;
  preferred_username?: string;
  upn?: string;
  email?: string;
  tid?: string;
  roles?: string[];
  scp?: string;
  exp?: number;
}

export interface EntraAuthResult {
  jwt: string;
  claims: DecodedEntraClaims;
  hasAdminRole: boolean;
  account: TeamMemberAccount;
}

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

async function generatePkcePair(): Promise<{ verifier: string; challenge: string }> {
  const randomBytes = new Uint8Array(32);
  window.crypto.getRandomValues(randomBytes);
  const verifier = base64UrlEncode(randomBytes);
  const encoder = new TextEncoder();
  const data = encoder.encode(verifier);
  const digest = await window.crypto.subtle.digest('SHA-256', data);
  const challenge = base64UrlEncode(new Uint8Array(digest));
  return { verifier, challenge };
}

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

export function checkHasAdminClaim(claims: DecodedEntraClaims): boolean {
  const roles = Array.isArray(claims.roles) ? claims.roles : [];
  const scopes =
    typeof claims.scp === 'string'
      ? claims.scp.split(' ').map((s) => s.trim())
      : [];
  const wids = Array.isArray((claims as Record<string, unknown>).wids)
    ? ((claims as Record<string, unknown>).wids as string[])
    : [];

  const accepted = [
    'admin',
    'administrator',
    'administrador',
    'global admin',
    'global administrator',
    'security administrator',
    'administrador_global',
    'administrador_remediacion',
    '62e90394-69f5-4237-9190-012177145e10', // Global Administrator
    '194ae4cb-b126-40b2-bd5b-6091b380977d', // Security Administrator
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', // Application Administrator
  ];

  const pool = [...roles, ...scopes, ...wids].map((c) => String(c).toLowerCase());
  return pool.some((c) => accepted.includes(c));
}

export function mapClaimsToTeamAccount(claims: DecodedEntraClaims): TeamMemberAccount {
  const email =
    claims.preferred_username ||
    claims.upn ||
    claims.email ||
    'admin@entraid.onmicrosoft.com';
  const fullName = claims.name || email.split('@')[0];
  const parts = fullName.trim().split(/\s+/);
  const initials =
    parts.length >= 2
      ? `${parts[0][0]}${parts[1][0]}`.toUpperCase()
      : fullName.slice(0, 2).toUpperCase();

  const roles = Array.isArray(claims.roles) ? claims.roles : [];
  const scopes =
    typeof claims.scp === 'string'
      ? claims.scp.split(' ').filter(Boolean)
      : [];

  const isAdmin = checkHasAdminClaim(claims);

  return {
    id: claims.oid || claims.sub || 'entra-authenticated-user',
    fullName,
    shortName: fullName,
    email,
    roleCode: isAdmin ? 'Administrador_Global' : 'Auditor_Lectura',
    roleLabel: isAdmin ? 'Entra ID Admin' : 'Sin Rol Admin',
    avatarBg: '0284c7',
    initials,
    scopes: roles.length > 0 ? roles : scopes.length > 0 ? scopes : ['Admin'],
    description:
      'Sesión autenticada mediante Microsoft Entra ID (MSAL OAuth 2.0 PKCE) con validación de claims JWT.',
    permissions: {
      canViewDashboard: isAdmin,
      canViewAuditLogs: isAdmin,
      canExecuteRemediation: isAdmin,
      canManageModulesAndRoles: isAdmin,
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

export function clearEntraJwtSession(): void {
  try {
    window.sessionStorage.removeItem(JWT_STORAGE_KEY);
    window.sessionStorage.removeItem(PKCE_VERIFIER_KEY);
    window.sessionStorage.removeItem(PKCE_STATE_KEY);
  } catch {
    // ignore
  }
}

/**
 * Inicia el flujo MSAL OAuth 2.0 Authorization Code + PKCE contra Microsoft Entra ID
 */
export async function startEntraMsalLoginRedirect(
  tenantId: string,
  clientId: string
): Promise<void> {
  const { verifier, challenge } = await generatePkcePair();
  const stateBytes = new Uint8Array(16);
  window.crypto.getRandomValues(stateBytes);
  const state = base64UrlEncode(stateBytes);

  window.sessionStorage.setItem(PKCE_VERIFIER_KEY, verifier);
  window.sessionStorage.setItem(PKCE_STATE_KEY, state);
  window.sessionStorage.setItem(PKCE_TENANT_KEY, tenantId);
  window.sessionStorage.setItem(PKCE_CLIENT_KEY, clientId);

  const redirectUri = window.location.origin;
  const params = new URLSearchParams({
    client_id: clientId,
    response_type: 'code',
    redirect_uri: redirectUri,
    response_mode: 'query',
    scope: `openid profile email api://${clientId}/.default`,
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'select_account',
  });

  // Fallback de scope estándar OIDC si el App Registration usa scopes openid profile
  const scopesParam = 'openid profile email';
  params.set('scope', scopesParam);

  const authorizeUrl = `https://login.microsoftonline.com/${encodeURIComponent(
    tenantId
  )}/oauth2/v2.0/authorize?${params.toString()}`;

  window.location.assign(authorizeUrl);
}

/**
 * Procesa el retorno desde Microsoft Entra ID (?code=... o #id_token=...) y obtiene el JWT
 */
export async function handleEntraRedirectIfPresent(
  apiBaseUrl: string,
  defaultTenantId: string,
  defaultClientId: string
): Promise<EntraAuthResult | null> {
  const url = new URL(window.location.href);
  const code = url.searchParams.get('code');
  const errorParam = url.searchParams.get('error');

  // Limpiar parámetros OAuth de la barra de direcciones si existen
  if (code || errorParam) {
    window.history.replaceState({}, document.title, window.location.pathname);
  }

  if (errorParam) {
    const desc = url.searchParams.get('error_description') || errorParam;
    throw new Error(`Entra ID rechazó el inicio de sesión: ${desc}`);
  }

  if (!code) {
    return null;
  }

  const verifier = window.sessionStorage.getItem(PKCE_VERIFIER_KEY) || '';
  const tenantId =
    window.sessionStorage.getItem(PKCE_TENANT_KEY) || defaultTenantId;
  const clientId =
    window.sessionStorage.getItem(PKCE_CLIENT_KEY) || defaultClientId;

  let data: {
    id_token?: string;
    access_token?: string;
    error?: string;
    error_description?: string;
  } | null = null;

  // 1. Intentar intercambio seguro a través de nuestro Backend (usa CLIENT_SECRET servidor-a-servidor)
  try {
    const backendRes = await fetch(`${apiBaseUrl.replace(/\/+$/, '')}/api/auth/exchange-code`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        code,
        codeVerifier: verifier,
        redirectUri: window.location.origin,
      }),
    });

    if (backendRes.ok) {
      const bData = await backendRes.json();
      data = {
        id_token: bData.idToken,
        access_token: bData.accessToken,
      };
    } else {
      const errJson = await backendRes.json().catch(() => ({}));
      console.warn('Aviso en backend exchange:', errJson);
    }
  } catch (backendErr) {
    console.warn(
      'No se pudo completar intercambio vía backend, probando directo a Microsoft:',
      backendErr
    );
  }

  // 2. Fallback: intercambio directo contra el endpoint token de Microsoft Entra ID
  if (!data || (!data.id_token && !data.access_token)) {
    const tokenEndpoint = `https://login.microsoftonline.com/${encodeURIComponent(
      tenantId
    )}/oauth2/v2.0/token`;

    const body = new URLSearchParams({
      client_id: clientId,
      scope: 'openid profile email',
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

    data = (await response.json()) as {
      id_token?: string;
      access_token?: string;
      error?: string;
      error_description?: string;
    };
  }

  if (!data || (!data.id_token && !data.access_token)) {
    throw new Error(
      data?.error_description ||
        data?.error ||
        'No se pudo intercambiar el código de autorización por un JWT de Microsoft Entra ID.'
    );
  }

  // Preferimos el token que contenga los claims de roles/identidad
  const idClaims = data.id_token ? decodeEntraJwt(data.id_token) : null;
  const accessClaims = data.access_token ? decodeEntraJwt(data.access_token) : null;

  let chosenToken = data.id_token || data.access_token!;
  let chosenClaims = idClaims || accessClaims;

  if (
    accessClaims &&
    checkHasAdminClaim(accessClaims) &&
    (!idClaims || !checkHasAdminClaim(idClaims))
  ) {
    chosenToken = data.access_token!;
    chosenClaims = accessClaims;
  }

  if (!chosenClaims) {
    throw new Error('El token recibido de Microsoft Entra ID no pudo ser decodificado.');
  }

  const hasAdminRole = checkHasAdminClaim(chosenClaims);
  const account = mapClaimsToTeamAccount(chosenClaims);

  if (hasAdminRole) {
    saveEntraJwtSession(chosenToken);
  }

  return {
    jwt: chosenToken,
    claims: chosenClaims,
    hasAdminRole,
    account,
  };
}
