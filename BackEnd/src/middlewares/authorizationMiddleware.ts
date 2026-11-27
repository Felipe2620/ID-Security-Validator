import { Request, Response, NextFunction } from 'express';
import {
  AppPermission,
  AppRoleCode,
  RolePermissionsFlags,
} from '../types/auth';

interface RoleDefinition {
  code: AppRoleCode;
  label: string;
  priority: number;
  acceptedClaimValues: readonly string[];
  permissions: readonly AppPermission[];
  flags: RolePermissionsFlags;
}

/**
 * Definición declarativa de los Roles de Aplicación (App Roles) creados en el
 * App Registration de Microsoft Entra ID y asignados a usuarios en el Tenant.
 *
 * NOTA DE SEGURIDAD:
 * Únicamente el claim `roles` del JWT (emitido por Entra ID según la asignación
 * en Enterprise Applications) puede otorgar estos roles. Los scopes delegados (`scp`)
 * como `openid`, `profile` o `User.Read` NUNCA otorgan privilegios RBAC.
 */
const APP_ROLE_DEFINITIONS: readonly RoleDefinition[] = [
  {
    code: 'Administrador_Global',
    label: 'Administrador Global',
    priority: 3,
    acceptedClaimValues: [
      'administrador_global',
      'admin',
      'global_admin',
      'globaladmin',
      'global administrator',
      'administrator',
      'administrador',
    ],
    permissions: [
      'dashboard:read',
      'scan:execute',
      'audit:read',
      'remediation:execute',
      'modules:manage',
      'tenant:test',
    ],
    flags: {
      canViewDashboard: true,
      canViewAuditLogs: true,
      canExecuteRemediation: true,
      canManageModulesAndRoles: true,
    },
  },
  {
    code: 'Administrador_Remediacion',
    label: 'Admin Remediación',
    priority: 2,
    acceptedClaimValues: [
      'administrador_remediacion',
      'admin_remediacion',
      'remediacion',
      'remediation_admin',
      'remediation',
      'operador_remediacion',
    ],
    permissions: [
      'dashboard:read',
      'scan:execute',
      'audit:read',
      'remediation:execute',
    ],
    flags: {
      canViewDashboard: true,
      canViewAuditLogs: true,
      canExecuteRemediation: true,
      canManageModulesAndRoles: false,
    },
  },
  {
    code: 'Auditor_Lectura',
    label: 'Auditor Lectura',
    priority: 1,
    acceptedClaimValues: [
      'auditor_lectura',
      'auditor',
      'lectura',
      'reader',
      'security_reader',
      'auditor_seguridad',
    ],
    permissions: ['dashboard:read', 'scan:execute', 'audit:read'],
    flags: {
      canViewDashboard: true,
      canViewAuditLogs: true,
      canExecuteRemediation: false,
      canManageModulesAndRoles: false,
    },
  },
];

const NO_PERMISSIONS_FLAGS: RolePermissionsFlags = {
  canViewDashboard: false,
  canViewAuditLogs: false,
  canExecuteRemediation: false,
  canManageModulesAndRoles: false,
};

export interface EvaluatedRoleContext {
  appRole: AppRoleCode | null;
  roleLabel: string;
  permissions: AppPermission[];
  permissionFlags: RolePermissionsFlags;
  isAdmin: boolean;
}

/**
 * Resuelve de forma determinista el Rol de Aplicación y los permisos efectivos
 * exclusivamente a partir del arreglo `roles` firmado dentro del JWT del usuario.
 */
export function evaluateTenantAppRoles(rawJwtRoles: string[]): EvaluatedRoleContext {
  const normalizedIncoming = rawJwtRoles
    .filter((r): r is string => typeof r === 'string')
    .map((r) => r.trim().toLowerCase())
    .filter(Boolean);

  if (normalizedIncoming.length === 0) {
    return {
      appRole: null,
      roleLabel: 'Sin Rol Asignado',
      permissions: [],
      permissionFlags: { ...NO_PERMISSIONS_FLAGS },
      isAdmin: false,
    };
  }

  // Como APP_ROLE_DEFINITIONS está ordenado de mayor a menor prioridad (3 -> 2 -> 1),
  // seleccionamos el rol de mayor jerarquía asignado al usuario en el Tenant.
  const matchedDefinitions = APP_ROLE_DEFINITIONS.filter((def) =>
    def.acceptedClaimValues.some((accepted) => normalizedIncoming.includes(accepted))
  );

  if (matchedDefinitions.length === 0) {
    return {
      appRole: null,
      roleLabel: 'Rol No Reconocido',
      permissions: [],
      permissionFlags: { ...NO_PERMISSIONS_FLAGS },
      isAdmin: false,
    };
  }

  const highestRole = matchedDefinitions[0];
  const combinedPermissions = Array.from(
    new Set(matchedDefinitions.flatMap((d) => d.permissions))
  );

  return {
    appRole: highestRole.code,
    roleLabel: highestRole.label,
    permissions: combinedPermissions,
    permissionFlags: { ...highestRole.flags },
    isAdmin: highestRole.code === 'Administrador_Global',
  };
}

export function getSupportedAppRolesCatalog() {
  return APP_ROLE_DEFINITIONS.map((def) => ({
    code: def.code,
    label: def.label,
    acceptedValuesInEntraJwt: def.acceptedClaimValues,
    permissions: def.permissions,
    flags: def.flags,
  }));
}

/**
 * Middleware #2 (Autorización RBAC - Nivel Base):
 * Exige que el usuario previamente autenticado por `authenticateEntraJwt` tenga
 * al menos un Rol de Aplicación válido asignado en el Tenant de Entra ID.
 */
export const requireAnyAppRole = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const authUser = req.authUser;

  if (!authUser) {
    return res.status(401).json({
      status: 'error',
      code: 'UNAUTHENTICATED_CONTEXT',
      message:
        'Fallo de secuencia de seguridad: El middleware de autorización requiere ejecutar primero el middleware de autenticación JWT.',
    });
  }

  if (!authUser.appRole) {
    return res.status(403).json({
      status: 'error',
      code: 'NO_APP_ROLE_ASSIGNED',
      message:
        'Acceso denegado: Su identidad fue autenticada en Microsoft Entra ID, pero su token JWT no contiene ningún Rol de Aplicación válido asignado en el Tenant.',
      details: {
        user: authUser.upn,
        tenantId: authUser.tenantId,
        jwtRolesClaim: authUser.roles,
        validAppRoles: APP_ROLE_DEFINITIONS.map((r) => r.code),
      },
    });
  }

  return next();
};

/**
 * Middleware #2 (Autorización RBAC por Lista de Roles de Aplicación):
 * Verifica que el rol asignado al usuario en el Tenant (`req.authUser.appRole`)
 * esté incluido dentro de los roles autorizados para el endpoint.
 */
export const authorizeRoles = (...allowedRoles: AppRoleCode[]) => {
  return (req: Request, res: Response, next: NextFunction) => {
    const authUser = req.authUser;

    if (!authUser) {
      return res.status(401).json({
        status: 'error',
        code: 'UNAUTHENTICATED_CONTEXT',
        message:
          'No existe un contexto de usuario autenticado. Debe pasar primero por authenticateEntraJwt.',
      });
    }

    if (!authUser.appRole) {
      return res.status(403).json({
        status: 'error',
        code: 'NO_APP_ROLE_ASSIGNED',
        message:
          'Acceso denegado: El usuario no tiene ningún Rol de Aplicación asignado en Microsoft Entra ID.',
        details: {
          user: authUser.upn,
          jwtRolesClaim: authUser.roles,
          requiredRoles: allowedRoles,
        },
      });
    }

    if (!allowedRoles.includes(authUser.appRole)) {
      return res.status(403).json({
        status: 'error',
        code: 'INSUFFICIENT_APP_ROLE',
        message: `Acceso denegado: Su rol actual "${authUser.appRole}" no tiene autorización para realizar esta operación. Roles permitidos: [${allowedRoles.join(', ')}].`,
        details: {
          user: authUser.upn,
          currentAppRole: authUser.appRole,
          jwtRolesClaim: authUser.roles,
          allowedRoles,
        },
      });
    }

    return next();
  };
};

/**
 * Middleware #2 (Autorización Granular por Capacidad/Permiso):
 * Verifica que el usuario posea todos los permisos específicos requeridos
 * derivados de su Rol de Aplicación en Entra ID.
 */
export const authorizePermissions = (...requiredPermissions: AppPermission[]) => {
  return (req: Request, res: Response, next: NextFunction) => {
    const authUser = req.authUser;

    if (!authUser) {
      return res.status(401).json({
        status: 'error',
        code: 'UNAUTHENTICATED_CONTEXT',
        message:
          'No existe un contexto de usuario autenticado. Debe pasar primero por authenticateEntraJwt.',
      });
    }

    if (!authUser.appRole) {
      return res.status(403).json({
        status: 'error',
        code: 'NO_APP_ROLE_ASSIGNED',
        message:
          'Acceso denegado: Su token JWT no posee un Rol de Aplicación asignado en el Tenant.',
        details: {
          user: authUser.upn,
          requiredPermissions,
        },
      });
    }

    const missingPermissions = requiredPermissions.filter(
      (perm) => !authUser.permissions.includes(perm)
    );

    if (missingPermissions.length > 0) {
      return res.status(403).json({
        status: 'error',
        code: 'FORBIDDEN_MISSING_PERMISSION',
        message: `Acceso denegado: El rol "${authUser.appRole}" no cuenta con los permisos requeridos [${missingPermissions.join(', ')}].`,
        details: {
          user: authUser.upn,
          currentAppRole: authUser.appRole,
          currentPermissions: authUser.permissions,
          missingPermissions,
        },
      });
    }

    return next();
  };
};
