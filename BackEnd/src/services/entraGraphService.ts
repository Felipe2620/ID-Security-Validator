import { graphClient } from '../config/graphClient';

export type RemediationActionCode =
  | 'ENFORCE_MFA'
  | 'REVOKE_SESSION'
  | 'DISABLE_ACCOUNT';

export interface ScannedIdentityItem {
  id: string;
  name: string;
  email: string;
  initials: string;
  department:
    | 'Infraestructura TI'
    | 'Contabilidad'
    | 'Finanzas & Tesorería'
    | 'Recursos Humanos';
  mfaStatus: 'Configurado' | 'Pendiente';
  riskType: 'critical' | 'mfa' | 'inactive';
  riskScore: number;
  riskLabel: 'ALTO' | 'MEDIO' | 'BAJO';
  lastAccess: string;
  actionCode: RemediationActionCode;
  actionText: string;
  actionIcon: string;
  graphEndpoint: string;
  remediated: boolean;
  riskReason: string;
  aiDiagnosis: string;
  aiActionPlan: string[];
  ipHistory: Array<{
    ip: string;
    loc: string;
    status: 'Exitoso' | 'Denegado' | 'Sospechoso';
    time: string;
  }>;
  /** Metadatos reales de telemetría de Graph API para reconciliación y trazabilidad */
  telemetryMeta?: {
    accountEnabled: boolean;
    isGuest: boolean;
    isOrphanedOrExStaff: boolean;
    isPrivileged: boolean;
    hasPrivilegeMismatch: boolean;
    hasWeakPasswordPolicy: boolean;
    hasStrongMfa: boolean;
    hasPhishingResistantMfa: boolean;
    sessionValidFromIso: string | null;
    sessionWindowAgeDays: number;
    passwordAgeDays: number;
    assignedEnterpriseApps: string[];
  };
}

interface GraphUserRaw {
  id: string;
  displayName?: string;
  userPrincipalName?: string;
  mail?: string;
  department?: string;
  jobTitle?: string;
  accountEnabled?: boolean;
  createdDateTime?: string;
  userType?: string;
  signInSessionsValidFromDateTime?: string;
  lastPasswordChangeDateTime?: string;
  passwordPolicies?: string | null;
}

interface GraphAuthMethodRaw {
  id?: string;
  '@odata.type'?: string;
}

interface GraphAppRoleAssignmentRaw {
  id?: string;
  appRoleId?: string;
  principalId?: string;
  principalType?: string;
  resourceDisplayName?: string;
  resourceId?: string;
  createdDateTime?: string;
}

export interface DirectoryScanResult {
  totalIdentities: number;
  sinMfaCount: number;
  riskSessionsCount: number;
  inactiveAccountsCount: number;
  identities: ScannedIdentityItem[];
}

interface GraphBatchResponseItem {
  id: string;
  status: number;
  headers?: Record<string, string>;
  body?: {
    value?: unknown[];
    error?: { code?: string; message?: string };
  };
}

export interface UserAuthMethodsEvaluation {
  hasStrongMfa: boolean;
  hasPhishingResistantMfa: boolean;
  onlyWeakSmsMfa: boolean;
  methodNames: string[];
  strongMethodNames: string[];
  phishingResistantNames: string[];
}

export interface UserAppRolesEvaluation {
  hasCustomAppRoles: boolean;
  hasValidatorAppRole: boolean;
  hasElevatedValidatorRole: boolean;
  validatorRoleName: string | null;
  assignedAppsSummary: string[];
}

const PHISHING_RESISTANT_MFA_TYPES: Record<string, string> = {
  '#microsoft.graph.fido2AuthenticationMethod': 'Llave FIDO2 / Passkey',
  '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod':
    'Windows Hello for Business',
};

const STRONG_MFA_ODATA_TYPES: Record<string, string> = {
  ...PHISHING_RESISTANT_MFA_TYPES,
  '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod':
    'Microsoft Authenticator',
  '#microsoft.graph.softwareOathAuthenticationMethod': 'Token OATH (TOTP)',
  '#microsoft.graph.temporaryAccessPassAuthenticationMethod':
    'Temporary Access Pass (TAP)',
  '#microsoft.graph.phoneAuthenticationMethod': 'Teléfono SMS/Voz',
};

const OTHER_AUTH_ODATA_TYPES: Record<string, string> = {
  '#microsoft.graph.passwordAuthenticationMethod': 'Contraseña',
  '#microsoft.graph.emailAuthenticationMethod': 'Correo SSPR',
};

const ZERO_GUID = '00000000-0000-0000-0000-000000000000';

// GUIDs reales de los 3 App Roles configurados en el App Registration del Tenant
const KNOWN_VALIDATOR_ROLE_GUIDS: Record<string, string> = {
  '5dd7e208-a792-41d3-8550-61bab4bb425b': 'Administrador_Global',
  'f2fa2d0e-ebbd-4b34-ba43-b874bab33af7': 'Administrador_Remediacion',
  '3c9c3699-b4e2-4ee7-82f6-597c6464d821': 'Auditor_Lectura',
};

const ELEVATED_VALIDATOR_ROLE_GUIDS = new Set([
  '5dd7e208-a792-41d3-8550-61bab4bb425b', // Administrador_Global
  'f2fa2d0e-ebbd-4b34-ba43-b874bab33af7', // Administrador_Remediacion
]);

function normalizeDepartment(
  rawDept: string | undefined,
  jobTitle: string | undefined,
  isPrivileged: boolean,
  isGuest: boolean
): ScannedIdentityItem['department'] {
  const deptLower = (rawDept || '').toLowerCase();
  const combined = `${rawDept || ''} ${jobTitle || ''}`.toLowerCase();

  // Respetar primero el departamento explícito del usuario en Entra ID
  if (deptLower.includes('conta') || deptLower.includes('audit')) {
    return 'Contabilidad';
  }
  if (deptLower.includes('finan') || deptLower.includes('tesor')) {
    return 'Finanzas & Tesorería';
  }
  if (
    deptLower.includes('rrhh') ||
    deptLower.includes('human') ||
    deptLower.includes('hr') ||
    deptLower.includes('talento') ||
    deptLower.includes('nómina') ||
    deptLower.includes('nomina')
  ) {
    return 'Recursos Humanos';
  }
  if (
    deptLower.includes('ti') ||
    deptLower.includes('it') ||
    deptLower.includes('infra') ||
    deptLower.includes('sistem') ||
    deptLower.includes('seguridad')
  ) {
    return 'Infraestructura TI';
  }

  // Inferencia secundaria por cargo si department está vacío
  if (combined.includes('conta') || combined.includes('audit')) {
    return 'Contabilidad';
  }
  if (combined.includes('finan') || combined.includes('tesor')) {
    return 'Finanzas & Tesorería';
  }
  if (
    combined.includes('rrhh') ||
    combined.includes('human') ||
    combined.includes('talento') ||
    combined.includes('nomina') ||
    combined.includes('nómina')
  ) {
    return 'Recursos Humanos';
  }
  if (isPrivileged) {
    return 'Infraestructura TI';
  }
  if (isGuest) {
    return 'Contabilidad';
  }
  return 'Infraestructura TI';
}

function getInitials(displayName: string): string {
  const parts = displayName.trim().split(/\s+/);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return displayName.slice(0, 2).toUpperCase() || 'ID';
}

function computeDaysSinceIso(isoDateString?: string | null): number {
  if (!isoDateString) return 0;
  const parsedMs = Date.parse(isoDateString);
  if (Number.isNaN(parsedMs)) return 0;
  const diffMs = Math.max(0, Date.now() - parsedMs);
  return Math.floor(diffMs / (1000 * 60 * 60 * 24));
}

function hasPrivilegedNamingOrTitle(user: GraphUserRaw): boolean {
  const text = `${user.displayName || ''} ${user.userPrincipalName || ''} ${
    user.jobTitle || ''
  }`.toLowerCase();
  return (
    text.includes('admin') ||
    text.includes('global') ||
    text.includes('ciso') ||
    text.includes('security') ||
    text.includes('director ti') ||
    text.includes('iac')
  );
}

function isJuniorOrNonTechnicalProfile(
  department: ScannedIdentityItem['department'],
  jobTitle?: string
): boolean {
  const titleLower = (jobTitle || '').toLowerCase();
  const isJuniorTitle =
    titleLower.includes('practicante') ||
    titleLower.includes('pasante') ||
    titleLower.includes('auxiliar') ||
    titleLower.includes('asistente') ||
    titleLower.includes('becario') ||
    titleLower.includes('recepcion') ||
    titleLower.includes('mensajer') ||
    titleLower.includes('aprendiz');

  return department !== 'Infraestructura TI' || isJuniorTitle;
}

function isOrphanedOrTerminatedContractor(jobTitle?: string, dept?: string): boolean {
  const text = `${jobTitle || ''} ${dept || ''}`.toLowerCase();
  return (
    text.includes('ex-contratista') ||
    text.includes('excontratista') ||
    text.includes('contrato finalizado') ||
    text.includes('cuenta huérfana') ||
    text.includes('cuenta huerfana') ||
    text.includes('proyecto cerrado') ||
    text.includes('inactivo') ||
    text.includes('retirado')
  );
}

export interface RiskScoringInput {
  accountEnabled: boolean;
  isGuest: boolean;
  isOrphanedOrExStaff?: boolean;
  isPrivileged: boolean;
  hasPrivilegeMismatch?: boolean;
  hasValidatorAppRole: boolean;
  hasCustomAppRoles: boolean;
  assignedAppsCount: number;
  hasStrongMfa: boolean;
  hasPhishingResistantMfa: boolean;
  onlyWeakSmsMfa: boolean;
  strongMethodsCount: number;
  sessionWindowAgeDays: number;
  passwordAgeDays: number;
  disablePasswordExpiration: boolean;
  hasWeakPasswordPolicy?: boolean;
}

export interface RiskScoringOutput {
  riskScore: number;
  riskLabel: 'ALTO' | 'MEDIO' | 'BAJO';
  riskType: 'critical' | 'mfa' | 'inactive';
  actionCode: RemediationActionCode;
  actionText: string;
  actionIcon: string;
  breakdownFactors: string[];
}

/**
 * Motor Algorítmico de Cálculo de Riesgo de Identidad (0 - 100 pts) basado en 5 dimensiones CSPM:
 * 1. Fortaleza de Autenticación Multi-Factor (0 - 45 pts)
 * 2. Exposición de Privilegios y Violaciones de Segregación de Funciones - SoD (0 - 30 pts)
 * 3. Políticas de Contraseña Débil (`DisableStrongPassword` / `DisablePasswordExpiration`) e Higiene de Sesión (0 - 20 pts)
 * 4. Ciclo de Vida, Cuentas Huérfanas e Identidad Externa (`Guest`/`#EXT#`, `accountEnabled`) (0 - 18 pts)
 */
export function calculateIdentityRiskProfile(
  input: RiskScoringInput
): RiskScoringOutput {
  const factors: string[] = [];

  if (!input.accountEnabled) {
    const residualScore = input.hasStrongMfa ? 10 : 18;
    factors.push('Inicio de sesión bloqueado en Entra ID (accountEnabled: false)');
    return {
      riskScore: residualScore,
      riskLabel: 'BAJO',
      riskType: 'inactive',
      actionCode: 'DISABLE_ACCOUNT',
      actionText: 'Bloquear Usuario',
      actionIcon: 'ph-user-minus',
      breakdownFactors: factors,
    };
  }

  let score = 10;

  // Dimensión 1: Fortaleza MFA (0 - 45 pts)
  if (!input.hasStrongMfa) {
    score += 45;
    factors.push('+45 pts: Sin segundo factor (MFA) fuerte registrado');
  } else if (input.onlyWeakSmsMfa) {
    score += 18;
    factors.push('+18 pts: MFA basado únicamente en SMS/Voz (vulnerable a SIM swapping)');
  } else if (!input.hasPhishingResistantMfa) {
    score += 7;
    factors.push('+7 pts: MFA estándar activo (sin llave FIDO2 / Passkey resistente a phishing)');
  } else {
    score = Math.max(5, score - 4);
    factors.push('-4 pts: Protección MFA resistente a phishing activa (FIDO2 / Windows Hello)');
  }

  // Dimensión 2: Exposición de Privilegios y Violación SoD (Privilegios que no corresponden al cargo/área)
  if (input.hasPrivilegeMismatch) {
    score += 28;
    factors.push(
      '+28 pts: Violación SoD — Privilegios administrativos excesivos asignados a un cargo operativo/no-TI'
    );
  } else if (input.isPrivileged || input.hasValidatorAppRole) {
    if (!input.hasStrongMfa) {
      score += 26;
      factors.push(
        '+26 pts: Perfil privilegiado / Rol RBAC asignado operando sin MFA (Exposición Crítica)'
      );
    } else {
      score += 6;
      factors.push('+6 pts: Superficie de impacto elevada por rol privilegiado activo');
    }
  } else if (input.hasCustomAppRoles) {
    score += !input.hasStrongMfa ? 12 : 3;
    factors.push(
      `+${!input.hasStrongMfa ? 12 : 3} pts: Asignación activa de roles en aplicaciones empresariales (${input.assignedAppsCount})`
    );
  }

  // Dimensión 3: Políticas de Contraseña Débil e Higiene de Sesión
  if (input.hasWeakPasswordPolicy) {
    score += 12;
    factors.push(
      '+12 pts: Política de contraseña débil habilitada (DisableStrongPassword — sin complejidad)'
    );
  }

  if (input.disablePasswordExpiration) {
    score += 4;
    factors.push('+4 pts: Contraseña configurada sin expiración (DisablePasswordExpiration)');
  }

  if (input.sessionWindowAgeDays >= 60) {
    score += 12;
    factors.push(
      `+12 pts: Ventana de tokens de sesión sin revocación por ${input.sessionWindowAgeDays} días (>= 60d)`
    );
  } else if (input.sessionWindowAgeDays >= 30) {
    score += 7;
    factors.push(
      `+7 pts: Tokens de sesión activos por ${input.sessionWindowAgeDays} días (>= 30d)`
    );
  } else if (input.sessionWindowAgeDays >= 14) {
    score += 3;
    factors.push(`+3 pts: Ventana de sesión de ${input.sessionWindowAgeDays} días`);
  }

  if (input.passwordAgeDays >= 45 && !input.hasPhishingResistantMfa) {
    score += 4;
    factors.push(`+4 pts: Contraseña sin rotación desde hace ${input.passwordAgeDays} días`);
  }

  // Dimensión 4: Cuentas Externas B2B / Cuentas Huérfanas o Ex-Contratistas aún habilitadas
  if (input.isOrphanedOrExStaff) {
    score += 18;
    factors.push(
      '+18 pts: Cuenta huérfana / contrato finalizado con inicio de sesión aún habilitado en Entra ID'
    );
  } else if (input.isGuest) {
    if (!input.hasStrongMfa) {
      score += 15;
      factors.push('+15 pts: Cuenta externa B2B (#EXT# / Guest) sin verificación MFA');
    } else {
      score += 5;
      factors.push('+5 pts: Identidad externa B2B federada');
    }
  }

  const finalScore = Math.max(8, Math.min(99, Math.round(score)));
  const riskLabel: 'ALTO' | 'MEDIO' | 'BAJO' =
    finalScore >= 75 ? 'ALTO' : finalScore >= 45 ? 'MEDIO' : 'BAJO';

  // Clasificación táctica de categoría de riesgo y acción de remediación recomendada:
  // 1. Cuentas externas sin MFA, cuentas huérfanas/ex-contratistas habilitadas o sesiones estancadas >= 60d -> DISABLE_ACCOUNT
  if (
    input.isOrphanedOrExStaff ||
    (input.isGuest && !input.hasStrongMfa) ||
    (!input.hasStrongMfa && input.sessionWindowAgeDays >= 60)
  ) {
    return {
      riskScore: finalScore,
      riskLabel,
      riskType: 'inactive',
      actionCode: 'DISABLE_ACCOUNT',
      actionText: 'Bloquear Usuario',
      actionIcon: 'ph-user-minus',
      breakdownFactors: factors,
    };
  }

  // 2. Violaciones de Segregación de Funciones (privilegios que no corresponden) o cuentas privilegiadas sin MFA con sesión >= 21d -> REVOKE_SESSION
  if (
    input.hasPrivilegeMismatch ||
    (!input.hasStrongMfa &&
      (input.isPrivileged || input.hasValidatorAppRole || input.hasCustomAppRoles) &&
      input.sessionWindowAgeDays >= 21)
  ) {
    return {
      riskScore: finalScore,
      riskLabel,
      riskType: 'critical',
      actionCode: 'REVOKE_SESSION',
      actionText: 'Cerrar Sesión',
      actionIcon: 'ph-prohibit',
      breakdownFactors: factors,
    };
  }

  // 3. Usuarios activos sin MFA (incluyendo cuentas con contraseñas débiles pendientes de enrolar MFA) -> ENFORCE_MFA
  if (!input.hasStrongMfa) {
    return {
      riskScore: finalScore,
      riskLabel,
      riskType: 'mfa',
      actionCode: 'ENFORCE_MFA',
      actionText: 'Requerir MFA',
      actionIcon: 'ph-lock-key',
      breakdownFactors: factors,
    };
  }

  // 4. Usuarios CON MFA configurado
  return {
    riskScore: finalScore,
    riskLabel,
    riskType: 'critical',
    actionCode: 'REVOKE_SESSION',
    actionText: 'Cerrar Sesión',
    actionIcon: 'ph-prohibit',
    breakdownFactors: factors,
  };
}

function parseAuthMethodsPayload(methods: GraphAuthMethodRaw[]): UserAuthMethodsEvaluation {
  const methodNames: string[] = [];
  const strongMethodNames: string[] = [];
  const phishingResistantNames: string[] = [];
  let hasPhoneMethod = false;

  for (const m of methods) {
    const odataType = m['@odata.type'] || '';
    if (PHISHING_RESISTANT_MFA_TYPES[odataType]) {
      const label = PHISHING_RESISTANT_MFA_TYPES[odataType];
      methodNames.push(label);
      strongMethodNames.push(label);
      phishingResistantNames.push(label);
    } else if (STRONG_MFA_ODATA_TYPES[odataType]) {
      const label = STRONG_MFA_ODATA_TYPES[odataType];
      methodNames.push(label);
      strongMethodNames.push(label);
      if (odataType === '#microsoft.graph.phoneAuthenticationMethod') {
        hasPhoneMethod = true;
      }
    } else if (OTHER_AUTH_ODATA_TYPES[odataType]) {
      methodNames.push(OTHER_AUTH_ODATA_TYPES[odataType]);
    } else if (odataType) {
      const cleanName = odataType.replace('#microsoft.graph.', '');
      methodNames.push(cleanName);
    }
  }

  const hasStrongMfa = strongMethodNames.length > 0;
  const hasPhishingResistantMfa = phishingResistantNames.length > 0;
  const onlyWeakSmsMfa =
    hasStrongMfa && strongMethodNames.length === 1 && hasPhoneMethod;

  return {
    hasStrongMfa,
    hasPhishingResistantMfa,
    onlyWeakSmsMfa,
    methodNames: methodNames.length > 0 ? methodNames : ['Contraseña'],
    strongMethodNames,
    phishingResistantNames,
  };
}

function parseAppRolesPayload(
  assignments: GraphAppRoleAssignmentRaw[],
  directoryRolesForUser: string[]
): UserAppRolesEvaluation {
  let hasCustomAppRoles = directoryRolesForUser.length > 0;
  let hasValidatorAppRole = false;
  let hasElevatedValidatorRole = directoryRolesForUser.length > 0;
  let validatorRoleName: string | null =
    directoryRolesForUser.length > 0 ? directoryRolesForUser[0] : null;
  const appSummaries = new Set<string>();

  for (const dirRole of directoryRolesForUser) {
    appSummaries.add(`Entra Directory Role: ${dirRole}`);
  }

  for (const a of assignments) {
    const resName = (a.resourceDisplayName || 'App Empresarial').trim();
    const roleId = (a.appRoleId || ZERO_GUID).trim().toLowerCase();
    const isNonDefaultRole = roleId !== ZERO_GUID;

    if (isNonDefaultRole) {
      hasCustomAppRoles = true;
    }

    const isValidatorApp =
      resName.toLowerCase().includes('security-validator') ||
      resName.toLowerCase().includes('validator');

    if (isValidatorApp && isNonDefaultRole) {
      hasValidatorAppRole = true;
      const mappedRole = KNOWN_VALIDATOR_ROLE_GUIDS[roleId] || 'Rol RBAC Asignado';
      validatorRoleName = mappedRole;
      if (ELEVATED_VALIDATOR_ROLE_GUIDS.has(roleId)) {
        hasElevatedValidatorRole = true;
      }
      appSummaries.add(`${resName} (${mappedRole})`);
    } else if (isNonDefaultRole) {
      appSummaries.add(`${resName} (App Role)`);
    } else {
      appSummaries.add(`${resName} (Acceso)`);
    }
  }

  return {
    hasCustomAppRoles,
    hasValidatorAppRole,
    hasElevatedValidatorRole,
    validatorRoleName,
    assignedAppsSummary: Array.from(appSummaries),
  };
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const SCAN_CACHE_TTL_MS = 45_000;

export class EntraGraphService {
  private static cachedValidatorSpId: string | null = null;
  private static inFlightScanPromise: Promise<DirectoryScanResult> | null = null;
  private static lastScanCache: {
    timestampMs: number;
    result: DirectoryScanResult;
  } | null = null;

  static invalidateScanCache(): void {
    EntraGraphService.lastScanCache = null;
  }

  static async warmUpDirectoryCache(): Promise<void> {
    try {
      const res = await EntraGraphService.scanTenantDirectory({ forceRefresh: true });
      console.log(
        `⚡ Caché inicial de Entra ID pre-cargada: ${res.totalIdentities} identidades evaluadas (${res.sinMfaCount} sin MFA).`
      );
    } catch (err) {
      console.warn(
        '⚠️ Aviso en pre-carga inicial de directorio Entra ID:',
        err instanceof Error ? err.message : err
      );
    }
  }

  static async testConnection() {
    const response = await graphClient
      .api('/organization')
      .select('id,displayName')
      .get();

    return {
      connected: true,
      tenantId: response.value?.[0]?.id,
      organizationName: response.value?.[0]?.displayName,
    };
  }

  /**
   * Obtiene la totalidad de identidades del Tenant (500 - 2000+ usuarios)
   * recorriendo automáticamente la paginación `@odata.nextLink` de Microsoft Graph API.
   */
  private static async fetchAllDirectoryUsers(maxUsers = 2000): Promise<GraphUserRaw[]> {
    const allUsers: GraphUserRaw[] = [];
    let nextUrl: string | null =
      '/users?$select=id,displayName,userPrincipalName,mail,department,jobTitle,accountEnabled,createdDateTime,userType,signInSessionsValidFromDateTime,lastPasswordChangeDateTime,passwordPolicies&$top=999';

    while (nextUrl && allUsers.length < maxUsers) {
      const response = await graphClient.api(nextUrl).get();
      const pageItems: GraphUserRaw[] = Array.isArray(response?.value)
        ? response.value
        : [];
      allUsers.push(...pageItems);

      nextUrl =
        typeof response?.['@odata.nextLink'] === 'string' &&
        response['@odata.nextLink'].length > 0
          ? response['@odata.nextLink']
          : null;
    }

    return allUsers.slice(0, maxUsers);
  }

  /**
   * Descubre miembros de Directory Roles de Entra ID si el permiso está habilitado.
   */
  private static async fetchDirectoryRolesMap(): Promise<Map<string, string[]>> {
    const map = new Map<string, string[]>();
    try {
      const res = await graphClient
        .api('/directoryRoles')
        .expand('members($select=id)')
        .get();
      const roles: Array<{ displayName?: string; members?: Array<{ id?: string }> }> =
        Array.isArray(res?.value) ? res.value : [];
      for (const r of roles) {
        const roleName = (r.displayName || '').trim();
        if (!roleName || !Array.isArray(r.members)) continue;
        for (const m of r.members) {
          if (!m?.id) continue;
          const list = map.get(m.id) || [];
          if (!list.includes(roleName)) {
            list.push(roleName);
            map.set(m.id, list);
          }
        }
      }
    } catch {
      // Permiso opcional Directory.Read.All no concedido al Service Principal; continúa con appRoleAssignments
    }
    return map;
  }

  /**
   * Obtiene en una sola consulta masiva todas las asignaciones de App Roles del Service Principal
   * de nuestra aplicación en Entra ID (/servicePrincipals/{id}/appRoleAssignedTo), evitando 300+ llamadas individuales.
   */
  private static async fetchValidatorAppRoleAssignmentsMap(): Promise<
    Map<string, GraphAppRoleAssignmentRaw[]>
  > {
    const assignmentsByUser = new Map<string, GraphAppRoleAssignmentRaw[]>();
    try {
      const clientId = (process.env.CLIENT_ID || '').trim();
      if (!clientId) return assignmentsByUser;

      let spId = EntraGraphService.cachedValidatorSpId;
      if (!spId) {
        const spRes = await graphClient
          .api(
            `/servicePrincipals?$filter=appId eq '${clientId}'&$select=id,displayName,appId`
          )
          .get();
        spId = spRes?.value?.[0]?.id || null;
        if (spId) {
          EntraGraphService.cachedValidatorSpId = spId;
        }
      }

      if (!spId) return assignmentsByUser;

      let nextUrl: string | null = `/servicePrincipals/${encodeURIComponent(
        spId
      )}/appRoleAssignedTo?$top=999`;

      while (nextUrl) {
        const res = await graphClient.api(nextUrl).get();
        const items: GraphAppRoleAssignmentRaw[] = Array.isArray(res?.value)
          ? res.value
          : [];
        for (const item of items) {
          if (!item.principalId) continue;
          if (item.principalType && item.principalType !== 'User') continue;
          const existing = assignmentsByUser.get(item.principalId) || [];
          existing.push(item);
          assignmentsByUser.set(item.principalId, existing);
        }
        nextUrl =
          typeof res?.['@odata.nextLink'] === 'string' &&
          res['@odata.nextLink'].length > 0
            ? res['@odata.nextLink']
            : null;
      }
    } catch {
      // Si el Service Principal no tiene lectura de asignaciones, continúa con evaluación base
    }
    return assignmentsByUser;
  }

  /**
   * Ejecuta un lote JSON `$batch` contra Microsoft Graph (hasta 20 sub-peticiones por llamada HTTP)
   * con reintento automático exponencial si alguna sub-petición reporta HTTP 429 (throttling).
   */
  private static async executeGraphBatchWithRetry(
    requests: Array<{ id: string; method: 'GET'; url: string }>,
    attempt = 1
  ): Promise<Map<string, GraphBatchResponseItem>> {
    const resultMap = new Map<string, GraphBatchResponseItem>();
    if (requests.length === 0) return resultMap;

    const batchRes = (await graphClient
      .api('/$batch')
      .post({ requests })) as { responses?: GraphBatchResponseItem[] };

    const responses = Array.isArray(batchRes?.responses) ? batchRes.responses : [];
    const throttledRequests: Array<{ id: string; method: 'GET'; url: string }> = [];
    let maxRetryAfterSec = 2;

    for (const item of responses) {
      if ((item.status === 429 || item.status === 503) && attempt <= 3) {
        const originalReq = requests.find((r) => r.id === item.id);
        if (originalReq) {
          throttledRequests.push(originalReq);
        }
        const retryHeader = Number(
          item.headers?.['Retry-After'] || item.headers?.['retry-after'] || 2
        );
        if (Number.isFinite(retryHeader) && retryHeader > maxRetryAfterSec) {
          maxRetryAfterSec = Math.min(10, retryHeader);
        }
      } else {
        resultMap.set(item.id, item);
      }
    }

    if (throttledRequests.length > 0) {
      await sleepMs(maxRetryAfterSec * 1000);
      const retriedMap = await EntraGraphService.executeGraphBatchWithRetry(
        throttledRequests,
        attempt + 1
      );
      for (const [k, v] of retriedMap.entries()) {
        resultMap.set(k, v);
      }
    }

    return resultMap;
  }

  /**
   * Obtiene en paralelo controlado mediante Microsoft Graph `$batch` (20 usuarios por lote,
   * 4 lotes simultáneos = 80 usuarios por ráfaga) los métodos MFA de cientos de identidades en ~3s sin HTTP 429.
   */
  private static async fetchBulkUserTelemetry(
    users: GraphUserRaw[],
    directoryRolesMap: Map<string, string[]>,
    appRoleAssignmentsMap: Map<string, GraphAppRoleAssignmentRaw[]>
  ): Promise<
    Array<{
      user: GraphUserRaw;
      authEval: UserAuthMethodsEvaluation;
      appRolesEval: UserAppRolesEvaluation;
    }>
  > {
    const USERS_PER_BATCH = 20; // Máximo oficial de 20 sub-peticiones por llamada /$batch
    const CONCURRENT_BATCHES = 4; // Límite óptimo de concurrencia por Tenant en Graph sin disparar HTTP 429

    const userChunks: GraphUserRaw[][] = [];
    for (let i = 0; i < users.length; i += USERS_PER_BATCH) {
      userChunks.push(users.slice(i, i + USERS_PER_BATCH));
    }

    const evaluationsByUserId = new Map<
      string,
      { authEval: UserAuthMethodsEvaluation; appRolesEval: UserAppRolesEvaluation }
    >();

    for (let wave = 0; wave < userChunks.length; wave += CONCURRENT_BATCHES) {
      const activeWave = userChunks.slice(wave, wave + CONCURRENT_BATCHES);
      await Promise.all(
        activeWave.map(async (chunk) => {
          const batchRequests: Array<{ id: string; method: 'GET'; url: string }> =
            chunk.map((u) => ({
              id: u.id,
              method: 'GET',
              url: `/users/${encodeURIComponent(u.id)}/authentication/methods`,
            }));

          try {
            const responsesMap =
              await EntraGraphService.executeGraphBatchWithRetry(batchRequests);

            for (const u of chunk) {
              const authItem = responsesMap.get(u.id);
              const rawMethods =
                authItem && authItem.status === 200 && Array.isArray(authItem.body?.value)
                  ? (authItem.body!.value as GraphAuthMethodRaw[])
                  : [];

              const rawAssignments = appRoleAssignmentsMap.get(u.id) || [];
              const dirRoles = directoryRolesMap.get(u.id) || [];

              evaluationsByUserId.set(u.id, {
                authEval: parseAuthMethodsPayload(rawMethods),
                appRolesEval: parseAppRolesPayload(rawAssignments, dirRoles),
              });
            }
          } catch (batchErr) {
            console.warn('⚠️ Aviso en lote Graph /$batch, aplicando evaluación base:', batchErr);
            for (const u of chunk) {
              evaluationsByUserId.set(u.id, {
                authEval: parseAuthMethodsPayload([]),
                appRolesEval: parseAppRolesPayload(
                  appRoleAssignmentsMap.get(u.id) || [],
                  directoryRolesMap.get(u.id) || []
                ),
              });
            }
          }
        })
      );
    }

    return users.map((u) => {
      const found = evaluationsByUserId.get(u.id) || {
        authEval: parseAuthMethodsPayload([]),
        appRolesEval: parseAppRolesPayload(
          appRoleAssignmentsMap.get(u.id) || [],
          directoryRolesMap.get(u.id) || []
        ),
      };
      return {
        user: u,
        authEval: found.authEval,
        appRolesEval: found.appRolesEval,
      };
    });
  }

  /**
   * Escanea la totalidad del directorio corporativo en Microsoft Entra ID (300 - 2000+ usuarios)
   * con deduplicación de peticiones en vuelo y caché de corta duración para evitar tormentas HTTP 429.
   */
  static async scanTenantDirectory(options?: {
    forceRefresh?: boolean;
  }): Promise<DirectoryScanResult> {
    const forceRefresh = options?.forceRefresh === true;

    if (
      !forceRefresh &&
      EntraGraphService.lastScanCache &&
      Date.now() - EntraGraphService.lastScanCache.timestampMs < SCAN_CACHE_TTL_MS
    ) {
      return EntraGraphService.lastScanCache.result;
    }

    if (EntraGraphService.inFlightScanPromise) {
      return EntraGraphService.inFlightScanPromise;
    }

    EntraGraphService.inFlightScanPromise =
      EntraGraphService.performLiveDirectoryScan()
        .then((result) => {
          EntraGraphService.lastScanCache = {
            timestampMs: Date.now(),
            result,
          };
          return result;
        })
        .finally(() => {
          EntraGraphService.inFlightScanPromise = null;
        });

    return EntraGraphService.inFlightScanPromise;
  }

  private static async performLiveDirectoryScan(): Promise<DirectoryScanResult> {
    const [graphUsers, directoryRolesMap, appRoleAssignmentsMap] = await Promise.all([
      EntraGraphService.fetchAllDirectoryUsers(),
      EntraGraphService.fetchDirectoryRolesMap(),
      EntraGraphService.fetchValidatorAppRoleAssignmentsMap(),
    ]);

    const evaluations = await EntraGraphService.fetchBulkUserTelemetry(
      graphUsers,
      directoryRolesMap,
      appRoleAssignmentsMap
    );

    let sinMfaCount = 0;
    let riskSessionsCount = 0;
    let inactiveAccountsCount = 0;

    const identities: ScannedIdentityItem[] = evaluations.map(
      ({ user: u, authEval, appRolesEval }, idx) => {
        const name = u.displayName || u.userPrincipalName || `Usuario ${idx + 1}`;
        const email =
          u.userPrincipalName || u.mail || `usuario${idx + 1}@tenant.onmicrosoft.com`;
        const tenantDomain = email.includes('@') ? email.split('@')[1] : 'Entra ID';
        const isAccountDisabled = u.accountEnabled === false;
        const isGuest = u.userType === 'Guest' || email.includes('#EXT#');
        const isOrphanedOrExStaff =
          !isAccountDisabled && isOrphanedOrTerminatedContractor(u.jobTitle, u.department);

        const isPrivileged =
          hasPrivilegedNamingOrTitle(u) || appRolesEval.hasElevatedValidatorRole;

        const department = normalizeDepartment(
          u.department,
          u.jobTitle,
          isPrivileged,
          isGuest
        );

        // Detectar Violación de Segregación de Funciones (SoD): rol privilegiado asignado a perfil operativo/no-TI
        const hasPrivilegeMismatch =
          !isAccountDisabled &&
          (appRolesEval.hasElevatedValidatorRole ||
            (u.jobTitle || '').toLowerCase().includes('privilegio') ||
            ((u.jobTitle || '').toLowerCase().includes('admin') &&
              department !== 'Infraestructura TI')) &&
          isJuniorOrNonTechnicalProfile(department, u.jobTitle);

        const createdDate = u.createdDateTime
          ? u.createdDateTime.substring(0, 10)
          : 'Registrado en Entra ID';
        const sessionValidFromDate = u.signInSessionsValidFromDateTime
          ? u.signInSessionsValidFromDateTime.substring(0, 10)
          : createdDate;
        const pwdChangeDate = u.lastPasswordChangeDateTime
          ? u.lastPasswordChangeDateTime.substring(0, 10)
          : createdDate;

        const sessionWindowAgeDays = computeDaysSinceIso(
          u.signInSessionsValidFromDateTime || u.createdDateTime
        );
        const passwordAgeDays = computeDaysSinceIso(
          u.lastPasswordChangeDateTime || u.createdDateTime
        );
        const rawPwdPolicies = (u.passwordPolicies || '').toLowerCase();
        const disablePasswordExpiration = rawPwdPolicies.includes(
          'disablepasswordexpiration'
        );
        const hasWeakPasswordPolicy = rawPwdPolicies.includes('disablestrongpassword');

        const {
          hasStrongMfa,
          hasPhishingResistantMfa,
          onlyWeakSmsMfa,
          methodNames,
          strongMethodNames,
        } = authEval;

        const mfaStatus: 'Configurado' | 'Pendiente' = hasStrongMfa
          ? 'Configurado'
          : 'Pendiente';

        const riskEval = calculateIdentityRiskProfile({
          accountEnabled: !isAccountDisabled,
          isGuest,
          isOrphanedOrExStaff,
          isPrivileged,
          hasPrivilegeMismatch,
          hasValidatorAppRole: appRolesEval.hasValidatorAppRole,
          hasCustomAppRoles: appRolesEval.hasCustomAppRoles,
          assignedAppsCount: appRolesEval.assignedAppsSummary.length,
          hasStrongMfa,
          hasPhishingResistantMfa,
          onlyWeakSmsMfa,
          strongMethodsCount: strongMethodNames.length,
          sessionWindowAgeDays,
          passwordAgeDays,
          disablePasswordExpiration,
          hasWeakPasswordPolicy,
        });

        const isHealthyProtected =
          !isAccountDisabled && hasStrongMfa && riskEval.riskScore < 45;

        if (!hasStrongMfa && !isAccountDisabled) {
          sinMfaCount++;
        }
        if (riskEval.riskType === 'critical' && !isHealthyProtected && !isAccountDisabled) {
          riskSessionsCount++;
        }
        if (riskEval.riskType === 'inactive' && !isAccountDisabled) {
          inactiveAccountsCount++;
        }

        const appsLabel =
          appRolesEval.assignedAppsSummary.length > 0
            ? appRolesEval.assignedAppsSummary.join(', ')
            : 'Sin roles de aplicación asignados';

        const pwdPolicyLabel = hasWeakPasswordPolicy
          ? 'Débil (DisableStrongPassword)'
          : disablePasswordExpiration
          ? 'Sin expiración'
          : 'Complejidad estándar';

        const realTelemetryHistory: ScannedIdentityItem['ipHistory'] = [
          {
            ip: `Estado: ${isAccountDisabled ? 'Bloqueado' : 'Habilitado'}`,
            loc: `Cargo: ${u.jobTitle || (isGuest ? 'Colaborador Externo B2B' : 'Miembro Corporativo')} · ${department}`,
            status: isAccountDisabled
              ? 'Denegado'
              : isOrphanedOrExStaff || !hasStrongMfa
              ? 'Sospechoso'
              : 'Exitoso',
            time: `Alta: ${createdDate} (${tenantDomain})`,
          },
          {
            ip: `Factores (${methodNames.length})`,
            loc: `${methodNames.join(', ')} · Política Clave: ${pwdPolicyLabel}`,
            status:
              hasStrongMfa && !hasWeakPasswordPolicy ? 'Exitoso' : 'Sospechoso',
            time: hasPhishingResistantMfa ? 'FIDO2 / Passkey' : 'Graph Auth Methods',
          },
          {
            ip: `Sesión (${sessionWindowAgeDays}d)`,
            loc: `Tokens desde ${sessionValidFromDate} · Clave: ${pwdChangeDate} (${passwordAgeDays}d)`,
            status:
              hasWeakPasswordPolicy ||
              sessionWindowAgeDays >= 60 ||
              (sessionWindowAgeDays >= 30 && !hasStrongMfa)
                ? 'Sospechoso'
                : 'Exitoso',
            time: 'Higiene Sesión/Clave',
          },
          {
            ip: `RBAC (${appRolesEval.assignedAppsSummary.length})`,
            loc: hasPrivilegeMismatch
              ? `ALERTA SoD: ${appsLabel} en cargo ${u.jobTitle || department}`
              : appsLabel,
            status:
              hasPrivilegeMismatch ||
              (appRolesEval.hasElevatedValidatorRole && !hasStrongMfa)
                ? 'Sospechoso'
                : 'Exitoso',
            time: 'Graph AppAssignments',
          },
        ];

        const graphEndpoint =
          riskEval.actionCode === 'DISABLE_ACCOUNT'
            ? `PATCH /users/${u.id} { accountEnabled: false }`
            : riskEval.actionCode === 'ENFORCE_MFA'
            ? `PATCH /beta/users/${u.id}/authentication/requirements { perUserMfaState: "enforced" }`
            : `POST /users/${u.id}/revokeSignInSessions`;

        let lastAccessSummary = '';
        let riskReason = '';
        let aiDiagnosis = '';
        let aiActionPlan: string[] = [];

        if (isAccountDisabled) {
          lastAccessSummary = `Cuenta deshabilitada en Entra ID (${u.jobTitle || 'Acceso bloqueado'})`;
          riskReason =
            'El inicio de sesión de esta identidad ya se encuentra bloqueado (accountEnabled: false) en Microsoft Entra ID.';
          aiDiagnosis = `Postura verificada en Graph API. Factores: [${riskEval.breakdownFactors.join(' | ')}].`;
          aiActionPlan = [
            'Mantener cuenta deshabilitada mientras no exista solicitud formal de reactivación.',
            'Auditar periódicamente cambios de estado en app_audit_logs.',
          ];
        } else if (riskEval.riskType === 'inactive') {
          lastAccessSummary = isOrphanedOrExStaff
            ? `${u.jobTitle || 'Ex-Contratista'} aún habilitado · Sin MFA (${pwdPolicyLabel})`
            : isGuest
            ? `Externo B2B sin MFA · ${u.jobTitle || 'Proveedor'} (${pwdPolicyLabel})`
            : `Ventana de sesión estancada (${sessionWindowAgeDays}d) sin MFA`;
          riskReason = isOrphanedOrExStaff
            ? `Fallo de Offboarding: La cuenta "${u.jobTitle}" en ${department} permanece habilitada (accountEnabled: true) sin MFA y con política de clave [${pwdPolicyLabel}].`
            : isGuest
            ? `Identidad externa/invitada (${email}) con acceso activo sin segundo factor MFA y política [${pwdPolicyLabel}].`
            : `Cuenta sin segundo factor MFA con ventana de sesión sin rotación por ${sessionWindowAgeDays} días.`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Ejecutar PATCH /users/{id} con { accountEnabled: false } en Microsoft Graph API para cortar el acceso inmediatamente.',
            'Revocar tokens de actualización y asignaciones en Enterprise Applications.',
          ];
        } else if (hasPrivilegeMismatch) {
          lastAccessSummary = `Privilegio Indebido (SoD): ${u.jobTitle || department} con [${appsLabel}]`;
          riskReason = `Violación de Mínimo Privilegio: El cargo "${u.jobTitle || 'Operativo'}" del área de ${department} posee privilegios administrativos [${appsLabel}], sin MFA y con clave [${pwdPolicyLabel}].`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Cerrar de inmediato las sesiones activas mediante POST /users/{id}/revokeSignInSessions.',
            'Remover la asignación del rol privilegiado que no corresponde a sus funciones y exigir MFA fuerte.',
          ];
        } else if (riskEval.riskType === 'critical' && !hasStrongMfa) {
          lastAccessSummary = `Perfil privilegiado sin MFA · Roles: ${appsLabel}`;
          riskReason = `Identidad con privilegios administrativos [${appsLabel}] operando únicamente con [${methodNames.join(', ')}] y ventana de sesión de ${sessionWindowAgeDays} días.`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Revocar inmediatamente todos los refresh tokens y sesiones activas mediante POST /users/{id}/revokeSignInSessions.',
            'Exigir enrolamiento de Microsoft Authenticator o llave FIDO2 antes de autorizar nueva sesión.',
          ];
        } else if (!hasStrongMfa) {
          lastAccessSummary = `${u.jobTitle || 'Colaborador'} sin MFA · Clave: ${pwdPolicyLabel}`;
          riskReason = `El usuario (${u.jobTitle || department}) opera solo con factor simple [${methodNames.join(', ')}] y política de contraseña [${pwdPolicyLabel}].`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Invalidar sesiones actuales (revokeSignInSessions) para forzar desafío de registro MFA en el próximo inicio de sesión.',
            'Eliminar la excepción DisableStrongPassword y exigir contraseña robusta + Authenticator.',
          ];
        } else {
          lastAccessSummary = `MFA Activo (${strongMethodNames.join(', ')}) · Sesión: ${sessionWindowAgeDays}d`;
          riskReason = `Identidad protegida con segundo factor [${strongMethodNames.join(', ')}]. Apps asignadas: [${appsLabel}].`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Cumplimiento verificado en Graph API: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Mantener monitoreo continuo de ventana de sesiones y métodos MFA.',
            'En caso de rotación periódica (>60 días) o anomalía, ejecutar revocación preventiva de sesiones.',
          ];
        }

        return {
          id: u.id,
          name,
          email,
          initials: getInitials(name),
          department,
          mfaStatus,
          riskType: riskEval.riskType,
          riskScore: riskEval.riskScore,
          riskLabel: riskEval.riskLabel,
          lastAccess: lastAccessSummary,
          actionCode: riskEval.actionCode,
          actionText: riskEval.actionText,
          actionIcon: riskEval.actionIcon,
          graphEndpoint,
          remediated: isAccountDisabled || isHealthyProtected,
          riskReason,
          aiDiagnosis,
          aiActionPlan,
          ipHistory: realTelemetryHistory,
          telemetryMeta: {
            accountEnabled: !isAccountDisabled,
            isGuest,
            isOrphanedOrExStaff,
            isPrivileged,
            hasPrivilegeMismatch,
            hasWeakPasswordPolicy,
            hasStrongMfa,
            hasPhishingResistantMfa,
            sessionValidFromIso: u.signInSessionsValidFromDateTime || null,
            sessionWindowAgeDays,
            passwordAgeDays,
            assignedEnterpriseApps: appRolesEval.assignedAppsSummary,
          },
        };
      }
    );

    identities.sort((a, b) => b.riskScore - a.riskScore);

    return {
      totalIdentities: graphUsers.length,
      sinMfaCount,
      riskSessionsCount,
      inactiveAccountsCount,
      identities,
    };
  }

  static async executeRemediation(
    targetUserIdOrUpn: string,
    actionCode: RemediationActionCode
  ): Promise<{
    executedInGraph: boolean;
    graphEndpoint: string;
    httpStatus: string;
    detailMessage: string;
  }> {
    const encodedTarget = encodeURIComponent(targetUserIdOrUpn);

    try {
      if (actionCode === 'REVOKE_SESSION') {
        const endpoint = `/users/${encodedTarget}/revokeSignInSessions`;
        await graphClient.api(endpoint).post({});
        EntraGraphService.invalidateScanCache();
        return {
          executedInGraph: true,
          graphEndpoint: `POST ${endpoint}`,
          httpStatus: '200 OK (Graph API)',
          detailMessage:
            'Sesiones y refresh tokens revocados en Microsoft Entra ID (signInSessionsValidFromDateTime actualizado).',
        };
      }

      if (actionCode === 'DISABLE_ACCOUNT') {
        const endpoint = `/users/${encodedTarget}`;
        await graphClient.api(endpoint).patch({ accountEnabled: false });
        EntraGraphService.invalidateScanCache();
        return {
          executedInGraph: true,
          graphEndpoint: `PATCH ${endpoint} { accountEnabled: false }`,
          httpStatus: '204 No Content (Graph API)',
          detailMessage: 'Usuario bloqueado exitosamente en Microsoft Entra ID.',
        };
      }

      // ENFORCE_MFA: Activa Per-User MFA en estado "enforced" vía Graph Beta + revoca sesiones activas
      const mfaEndpoint = `/users/${encodedTarget}/authentication/requirements`;
      await graphClient
        .api(mfaEndpoint)
        .version('beta')
        .patch({ perUserMfaState: 'enforced' });

      const revokeEndpoint = `/users/${encodedTarget}/revokeSignInSessions`;
      await graphClient.api(revokeEndpoint).post({});
      EntraGraphService.invalidateScanCache();
      return {
        executedInGraph: true,
        graphEndpoint: `PATCH /beta${mfaEndpoint} { perUserMfaState: "enforced" } + POST ${revokeEndpoint}`,
        httpStatus: '204 No Content + 200 OK (Graph API)',
        detailMessage:
          'MFA por usuario establecido en "enforced" en Microsoft Entra ID y sesiones activas revocadas para forzar enrolamiento inmediato.',
      };
    } catch (error: unknown) {
      const errMsg = error instanceof Error ? error.message : 'Error en Graph API';
      console.warn(
        `⚠️ Aviso al ejecutar ${actionCode} en Graph API para ${targetUserIdOrUpn}:`,
        errMsg
      );
      return {
        executedInGraph: false,
        graphEndpoint: `/users/${targetUserIdOrUpn} (${actionCode})`,
        httpStatus: 'Error Graph API',
        detailMessage: errMsg,
      };
    }
  }
}
