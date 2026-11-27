export type AppRoleCode =
  | 'Administrador_Global'
  | 'Administrador_Remediacion'
  | 'Auditor_Lectura';

export type AppPermission =
  | 'dashboard:read'
  | 'scan:execute'
  | 'audit:read'
  | 'remediation:execute'
  | 'modules:manage'
  | 'tenant:test';

export interface RolePermissionsFlags {
  canViewDashboard: boolean;
  canViewAuditLogs: boolean;
  canExecuteRemediation: boolean;
  canManageModulesAndRoles: boolean;
}

export interface EntraJwtHeader {
  alg?: string;
  typ?: string;
  kid?: string;
  x5t?: string;
  nonce?: string;
  [key: string]: unknown;
}

export interface EntraTokenPayload {
  aud?: string | string[];
  iss?: string;
  iat?: number;
  nbf?: number;
  exp?: number;
  tid?: string;
  oid?: string;
  sub?: string;
  name?: string;
  preferred_username?: string;
  upn?: string;
  email?: string;
  roles?: string[];
  scp?: string;
  wids?: string[];
  azp?: string;
  appid?: string;
  ver?: string;
  uti?: string;
  rh?: string;
  [key: string]: unknown;
}

export interface VerifiedTokenMetadata {
  alg: 'RS256';
  kid: string;
  issuer: string;
  audience: string;
  tenantId: string;
  issuedAt?: number;
  notBefore?: number;
  expiresAt: number;
  jwksUri: string;
}

export interface AuthenticatedEntraUser {
  oid: string;
  sub: string;
  upn: string;
  name: string;
  tenantId: string;
  /** Roles crudos emitidos por Microsoft Entra ID en el claim `roles` del JWT */
  roles: string[];
  /** Scopes delegados OAuth 2.0 en el claim `scp` (informativos, no otorgan App Roles) */
  scopes: string[];
  /** Rol canónico de la aplicación resuelto según la asignación en el Tenant */
  appRole: AppRoleCode | null;
  /** Etiqueta legible del rol activo */
  roleLabel: string;
  /** Lista de permisos granulares efectivos en el Backend */
  permissions: AppPermission[];
  /** Banderas de autorización sincronizadas con la interfaz web */
  permissionFlags: RolePermissionsFlags;
  /** Indica si el rol resuelto corresponde a Administrador_Global */
  isAdmin: boolean;
  /** Metadatos criptográficos de la verificación JWKS, iss y aud */
  tokenMeta: VerifiedTokenMetadata;
  /** Payload completo verificado del JWT */
  rawClaims: EntraTokenPayload;
}

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthenticatedEntraUser;
    }
  }
}
