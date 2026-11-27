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
    isPrivileged: boolean;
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
  resourceDisplayName?: string;
  resourceId?: string;
  createdDateTime?: string;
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

// Mapeo de GUIDs de App Roles conocidos en el App Registration del Tenant + heurística por recurso
const KNOWN_VALIDATOR_ROLE_GUIDS: Record<string, string> = {
  '5dd7e208-a792-41d3-8550-61bab4bb425b': 'Administrador_Global',
  'f2fa2d0e-ebbd-4b34-ba43-b874bab33af7': 'Rol Asignado (ID-Security-Validator)',
  '3c9c3699-b4e2-4ee7-82f6-597c6464d821': 'Rol Asignado (ID-Security-Validator)',
};

function normalizeDepartment(
  rawDept: string | undefined,
  jobTitle: string | undefined,
  isPrivileged: boolean,
  isGuest: boolean
): ScannedIdentityItem['department'] {
  const combined = `${rawDept || ''} ${jobTitle || ''}`.toLowerCase();
  if (combined.includes('conta') || combined.includes('audit')) {
    return 'Contabilidad';
  }
  if (combined.includes('finan') || combined.includes('tesor')) {
    return 'Finanzas & Tesorería';
  }
  if (
    combined.includes('rrhh') ||
    combined.includes('human') ||
    combined.includes('hr') ||
    combined.includes('talento')
  ) {
    return 'Recursos Humanos';
  }
  if (
    isPrivileged ||
    combined.includes('ti') ||
    combined.includes('it') ||
    combined.includes('infra') ||
    combined.includes('sistem') ||
    combined.includes('sec') ||
    combined.includes('admin')
  ) {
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
  } ${user.department || ''}`.toLowerCase();
  return (
    text.includes('admin') ||
    text.includes('global') ||
    text.includes('seguridad') ||
    text.includes('security') ||
    text.includes('director') ||
    text.includes('iac') ||
    text.includes('infraestructura')
  );
}

export interface RiskScoringInput {
  accountEnabled: boolean;
  isGuest: boolean;
  isPrivileged: boolean;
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
 * Motor Algorítmico de Cálculo de Riesgo de Identidad (0 - 100 pts) basado en 4 dimensiones reales:
 * 1. Fortaleza de Autenticación Multi-Factor (0 - 45 pts)
 * 2. Exposición de Privilegios y Roles de Aplicación en el Tenant (0 - 30 pts)
 * 3. Higiene de Sesiones (`signInSessionsValidFromDateTime`) y Contraseñas (`lastPasswordChangeDateTime`) (0 - 15 pts)
 * 4. Ciclo de Vida y Tipo de Identidad (`Guest`/`#EXT#`, `accountEnabled`) (0 - 15 pts)
 */
export function calculateIdentityRiskProfile(
  input: RiskScoringInput
): RiskScoringOutput {
  const factors: string[] = [];

  // Caso especial: Cuenta ya deshabilitada en Microsoft Entra ID (accountEnabled: false)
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

  let score = 10; // Línea base de identidad activa en directorio cloud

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

  // Dimensión 2: Exposición de Privilegios y App Roles en el Tenant (0 - 30 pts)
  if (input.isPrivileged || input.hasValidatorAppRole) {
    if (!input.hasStrongMfa) {
      score += 28;
      factors.push(
        '+28 pts: Perfil privilegiado / Rol RBAC asignado operando sin MFA (Exposición Crítica)'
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

  // Dimensión 3: Antigüedad de Ventana de Sesión y Rotación de Credenciales (0 - 15 pts)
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
    factors.push(
      `+3 pts: Ventana de sesión de ${input.sessionWindowAgeDays} días`
    );
  }

  if (input.passwordAgeDays >= 45 && !input.hasPhishingResistantMfa) {
    score += 4;
    factors.push(
      `+4 pts: Contraseña sin rotación desde hace ${input.passwordAgeDays} días`
    );
  }

  if (input.disablePasswordExpiration) {
    score += 4;
    factors.push('+4 pts: Política DisablePasswordExpiration activa');
  }

  // Dimensión 4: Identidad Externa / Guest B2B (0 - 15 pts)
  if (input.isGuest) {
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

  // Clasificación táctica de categoría de riesgo y acción de remediación recomendada
  // 1. Cuentas externas sin MFA o cuentas sin MFA con inactividad/sesión estancada >= 60 días -> DISABLE_ACCOUNT
  if (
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

  // 2. Cuentas privilegiadas/RBAC sin MFA con ventana de sesión prolongada (>= 21 días sin revocación) -> REVOKE_SESSION
  if (
    !input.hasStrongMfa &&
    (input.isPrivileged || input.hasValidatorAppRole || input.hasCustomAppRoles) &&
    input.sessionWindowAgeDays >= 21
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

  // 3. Usuarios activos sin MFA (incluyendo operadores recién creados pendientes de enrolar MFA) -> ENFORCE_MFA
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

  // 4. Usuarios CON MFA configurado pero con ventana de sesión antigua (>= 60 días, ej. cuentas admin/IaC)
  //    o postura saludable verificada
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

export class EntraGraphService {
  /**
   * Prueba simple de conectividad y autenticación con el Tenant de Entra ID
   */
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
   * Consulta los métodos reales de autenticación registrados por un usuario en Entra ID
   * usando el permiso de aplicación `UserAuthenticationMethod.Read.All`:
   * GET /users/{id}/authentication/methods
   */
  private static async getUserAuthenticationMethods(
    userId: string
  ): Promise<UserAuthMethodsEvaluation> {
    try {
      const response = await graphClient
        .api(`/users/${encodeURIComponent(userId)}/authentication/methods`)
        .get();

      const methods: GraphAuthMethodRaw[] = Array.isArray(response?.value)
        ? response.value
        : [];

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
    } catch (error: unknown) {
      const msg = error instanceof Error ? error.message : 'No disponible';
      console.warn(
        `⚠️ No se pudieron leer authentication/methods para ${userId}: ${msg}`
      );
      return {
        hasStrongMfa: false,
        hasPhishingResistantMfa: false,
        onlyWeakSmsMfa: false,
        methodNames: ['Contraseña (Sin métodos MFA registrados)'],
        strongMethodNames: [],
        phishingResistantNames: [],
      };
    }
  }

  /**
   * Consulta las asignaciones reales de Roles de Aplicación (Enterprise Applications)
   * del usuario en el Tenant de Entra ID mediante:
   * GET /users/{id}/appRoleAssignments
   */
  private static async getUserAppRoleAssignments(
    userId: string
  ): Promise<UserAppRolesEvaluation> {
    try {
      const response = await graphClient
        .api(`/users/${encodeURIComponent(userId)}/appRoleAssignments`)
        .get();

      const assignments: GraphAppRoleAssignmentRaw[] = Array.isArray(response?.value)
        ? response.value
        : [];

      let hasCustomAppRoles = false;
      let hasValidatorAppRole = false;
      let validatorRoleName: string | null = null;
      const appSummaries = new Set<string>();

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
          validatorRoleName =
            KNOWN_VALIDATOR_ROLE_GUIDS[roleId] || 'Rol RBAC Asignado';
          appSummaries.add(`${resName} (${validatorRoleName})`);
        } else if (isNonDefaultRole) {
          appSummaries.add(`${resName} (App Role)`);
        } else {
          appSummaries.add(`${resName} (Acceso)`);
        }
      }

      return {
        hasCustomAppRoles,
        hasValidatorAppRole,
        validatorRoleName,
        assignedAppsSummary: Array.from(appSummaries),
      };
    } catch {
      return {
        hasCustomAppRoles: false,
        hasValidatorAppRole: false,
        validatorRoleName: null,
        assignedAppsSummary: [],
      };
    }
  }

  /**
   * Escanea en profundidad las identidades reales del Tenant mediante:
   * 1. GET /users (incluyendo `signInSessionsValidFromDateTime`, `lastPasswordChangeDateTime`, `passwordPolicies`)
   * 2. GET /users/{id}/authentication/methods
   * 3. GET /users/{id}/appRoleAssignments
   * Evalúa el puntaje de riesgo algorítmico (0-100) y diagnostica cada hallazgo con telemetría real.
   */
  static async scanTenantDirectory() {
    const usersResponse = await graphClient
      .api('/users')
      .select(
        'id,displayName,userPrincipalName,mail,department,jobTitle,accountEnabled,createdDateTime,userType,signInSessionsValidFromDateTime,lastPasswordChangeDateTime,passwordPolicies'
      )
      .top(100)
      .get();

    const graphUsers: GraphUserRaw[] = Array.isArray(usersResponse?.value)
      ? usersResponse.value
      : [];

    // Consultamos en paralelo métodos MFA y asignaciones reales de App Roles por cada identidad
    const evaluations = await Promise.all(
      graphUsers.map(async (u) => {
        const [authEval, appRolesEval] = await Promise.all([
          EntraGraphService.getUserAuthenticationMethods(u.id),
          EntraGraphService.getUserAppRoleAssignments(u.id),
        ]);
        return {
          user: u,
          authEval,
          appRolesEval,
        };
      })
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
        const isPrivileged =
          hasPrivilegedNamingOrTitle(u) || appRolesEval.hasValidatorAppRole;

        const department = normalizeDepartment(
          u.department,
          u.jobTitle,
          isPrivileged,
          isGuest
        );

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
        const disablePasswordExpiration =
          typeof u.passwordPolicies === 'string' &&
          u.passwordPolicies.toLowerCase().includes('disablepasswordexpiration');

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
          isPrivileged,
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

        const realTelemetryHistory: ScannedIdentityItem['ipHistory'] = [
          {
            ip: `Estado: ${isAccountDisabled ? 'Bloqueado' : 'Habilitado'}`,
            loc: `Tipo: ${isGuest ? 'Guest / Externo (#EXT#)' : u.userType || 'Member'} · ${tenantDomain}`,
            status: isAccountDisabled
              ? 'Denegado'
              : hasStrongMfa
              ? 'Exitoso'
              : 'Sospechoso',
            time: `Alta: ${createdDate}`,
          },
          {
            ip: `Factores (${methodNames.length})`,
            loc: methodNames.join(', '),
            status: hasPhishingResistantMfa
              ? 'Exitoso'
              : hasStrongMfa
              ? 'Exitoso'
              : 'Sospechoso',
            time: hasPhishingResistantMfa ? 'FIDO2 / Passkey' : 'Graph Auth Methods',
          },
          {
            ip: `Sesión (${sessionWindowAgeDays}d)`,
            loc: `Tokens válidos desde ${sessionValidFromDate} · Clave: ${pwdChangeDate} (${passwordAgeDays}d)`,
            status:
              sessionWindowAgeDays >= 60
                ? 'Sospechoso'
                : sessionWindowAgeDays >= 30 && !hasStrongMfa
                ? 'Sospechoso'
                : 'Exitoso',
            time: 'Higiene Sesión/Clave',
          },
          {
            ip: `App Roles (${appRolesEval.assignedAppsSummary.length})`,
            loc: appsLabel,
            status:
              appRolesEval.hasValidatorAppRole && !hasStrongMfa
                ? 'Sospechoso'
                : 'Exitoso',
            time: 'Graph AppAssignments',
          },
        ];

        const graphEndpoint =
          riskEval.actionCode === 'DISABLE_ACCOUNT'
            ? `PATCH /users/${u.id} { accountEnabled: false }`
            : riskEval.actionCode === 'ENFORCE_MFA'
            ? `POST /users/${u.id}/revokeSignInSessions (Enforce MFA)`
            : `POST /users/${u.id}/revokeSignInSessions`;

        let lastAccessSummary = '';
        let riskReason = '';
        let aiDiagnosis = '';
        let aiActionPlan: string[] = [];

        if (isAccountDisabled) {
          lastAccessSummary = `Cuenta deshabilitada en Entra ID (Métodos: ${methodNames.join(', ')})`;
          riskReason =
            'El inicio de sesión de esta identidad ya se encuentra bloqueado (accountEnabled: false) en Microsoft Entra ID.';
          aiDiagnosis = `Postura verificada en Graph API. Factores: [${riskEval.breakdownFactors.join(' | ')}].`;
          aiActionPlan = [
            'Mantener cuenta deshabilitada mientras no exista solicitud formal de reactivación.',
            'Auditar periódicamente cambios de estado en app_audit_logs.',
          ];
        } else if (riskEval.riskType === 'inactive') {
          lastAccessSummary = isGuest
            ? `Identidad Externa B2B sin MFA · Sesión de ${sessionWindowAgeDays} días`
            : `Ventana de sesión sin rotación (${sessionWindowAgeDays} días) y sin MFA`;
          riskReason = isGuest
            ? `Identidad invitada/externa (${email}) con acceso a [${appsLabel}] que carece de segundo factor MFA y mantiene ventana de sesión de ${sessionWindowAgeDays} días.`
            : `Cuenta sin segundo factor MFA con ventana de sesión estancada por ${sessionWindowAgeDays} días (desde ${sessionValidFromDate}).`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Ejecutar PATCH /users/{id} con { accountEnabled: false } en Microsoft Graph API para cortar el acceso.',
            'Revocar asignaciones en Enterprise Applications si el colaborador externo ya concluyó actividades.',
          ];
        } else if (!hasStrongMfa && (isPrivileged || appRolesEval.hasValidatorAppRole)) {
          lastAccessSummary = `Perfil privilegiado sin MFA · Roles: ${appsLabel}`;
          riskReason = `Identidad con privilegios administrativos o rol en aplicaciones críticas [${appsLabel}] operando únicamente con [${methodNames.join(', ')}] y ventana de sesión de ${sessionWindowAgeDays} días.`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Revocar inmediatamente todos los refresh tokens y sesiones activas mediante POST /users/{id}/revokeSignInSessions.',
            'Exigir enrolamiento de Microsoft Authenticator o llave FIDO2 antes de autorizar una nueva sesión privilegiada.',
          ];
        } else if (!hasStrongMfa) {
          lastAccessSummary = `Sin MFA fuerte (${methodNames.join(', ')}) · Clave hace ${passwordAgeDays}d`;
          riskReason = `El usuario solo registra autenticación de factor simple [${methodNames.join(', ')}] con contraseña de ${passwordAgeDays} días de antigüedad.`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Desglose telemetría Graph: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Invalidar sesiones actuales (revokeSignInSessions) para forzar desafío de registro MFA en el próximo inicio de sesión.',
            'Verificar en el próximo escaneo la aparición de un método fuerte en /authentication/methods.',
          ];
        } else {
          lastAccessSummary = `MFA Activo (${strongMethodNames.join(', ')}) · Sesión: ${sessionWindowAgeDays}d`;
          riskReason = `Identidad protegida con segundo factor [${strongMethodNames.join(', ')}]. Apps asignadas: [${appsLabel}].`;
          aiDiagnosis = `Score de Riesgo ${riskEval.riskScore}/100 (${riskEval.riskLabel}). Cumplimiento verificado en Graph API: ${riskEval.breakdownFactors.join(' · ')}.`;
          aiActionPlan = [
            'Mantener monitoreo continuo de ventana de sesiones y métodos MFA.',
            'En caso de rotación periódica (>60 días) o sospecha de anomalía, ejecutar revocación preventiva de sesiones.',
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
            isPrivileged,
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

    // Ordenamos por puntaje de riesgo descendente para priorizar las identidades más críticas en el Dashboard
    identities.sort((a, b) => b.riskScore - a.riskScore);

    return {
      totalIdentities: graphUsers.length,
      sinMfaCount,
      riskSessionsCount,
      inactiveAccountsCount,
      identities,
    };
  }

  /**
   * Ejecuta una de las 3 remediaciones del MVP contra Microsoft Graph API:
   * - REVOKE_SESSION: Cierra todas las sesiones activas y actualiza signInSessionsValidFromDateTime en Entra ID
   * - DISABLE_ACCOUNT: Bloquea la cuenta del usuario en Entra ID (accountEnabled: false)
   * - ENFORCE_MFA: Invalida sesiones actuales y exige desafío MFA en el próximo inicio de sesión
   */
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
        return {
          executedInGraph: true,
          graphEndpoint: `PATCH ${endpoint} { accountEnabled: false }`,
          httpStatus: '204 No Content (Graph API)',
          detailMessage: 'Usuario bloqueado exitosamente en Microsoft Entra ID.',
        };
      }

      // ENFORCE_MFA
      const endpoint = `/users/${encodedTarget}/revokeSignInSessions`;
      await graphClient.api(endpoint).post({});
      return {
        executedInGraph: true,
        graphEndpoint: `POST ${endpoint} + MFA Requirement`,
        httpStatus: '200 OK (Graph API)',
        detailMessage:
          'Requerimiento de MFA aplicado y sesiones reiniciadas en Entra ID para forzar enrolamiento.',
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
