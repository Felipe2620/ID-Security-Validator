import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from 'react';
import { INITIAL_UNAUTHENTICATED_USER } from '../data/mockSecurityData';
import type {
  AppPermission,
  RoleCode,
  TeamMemberAccount,
} from '../types/security';
import {
  clearEntraJwtSession,
  decodeEntraJwt,
  EntraAuthHttpError,
  getSavedEntraJwt,
  handleEntraRedirectIfPresent,
  resolveAppRoleFromJwtRoles,
  startEntraMsalLoginRedirect,
  terminateEntraSessionOnServer,
  verifyJwtSessionWithBackend,
} from '../utils/msalEntraClient';
import {
  getOrCreateCsrfToken,
  getSecurityEnvConfig,
} from '../utils/securityValidation';

export interface AuthSessionEvent {
  type: 'login_success' | 'auth_error' | 'session_expired' | 'logout';
  message: string;
  errorScope?: string;
}

interface AuthContextValue {
  isAuthenticated: boolean;
  isInitializingAuth: boolean;
  isLoggingIn: boolean;
  currentUser: TeamMemberAccount;
  jwt: string | null;
  csrfToken: string;
  jwtRemainingSeconds: number | null;
  isReadOnlyAuditor: boolean;
  lastAuthEvent: AuthSessionEvent | null;
  clearAuthEvent: () => void;
  hasPermission: (permission: AppPermission) => boolean;
  hasAnyRole: (...roles: RoleCode[]) => boolean;
  loginWithEntraRedirect: (tenantId: string, clientId: string) => Promise<void>;
  loginWithRawJwt: (rawJwt: string) => Promise<boolean>;
  logout: (expiredReason?: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const FALLBACK_PERMISSIONS_BY_ROLE: Record<RoleCode, readonly AppPermission[]> = {
  Administrador_Global: [
    'dashboard:read',
    'scan:execute',
    'audit:read',
    'remediation:execute',
    'modules:manage',
    'tenant:test',
  ],
  Administrador_Remediacion: [
    'dashboard:read',
    'scan:execute',
    'audit:read',
    'remediation:execute',
  ],
  Auditor_Lectura: ['dashboard:read', 'scan:execute', 'audit:read'],
};

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const envConfig = useMemo(() => getSecurityEnvConfig(), []);
  const csrfToken = useMemo(() => getOrCreateCsrfToken(), []);

  const [isAuthenticated, setIsAuthenticated] = useState<boolean>(false);
  const [isInitializingAuth, setIsInitializingAuth] = useState<boolean>(true);
  const [isLoggingIn, setIsLoggingIn] = useState<boolean>(false);
  const [currentUser, setCurrentUser] = useState<TeamMemberAccount>(
    INITIAL_UNAUTHENTICATED_USER
  );
  const [jwt, setJwt] = useState<string | null>(null);
  const [jwtRemainingSeconds, setJwtRemainingSeconds] = useState<number | null>(null);
  const [lastAuthEvent, setLastAuthEvent] = useState<AuthSessionEvent | null>(null);

  const clearAuthEvent = useCallback(() => {
    setLastAuthEvent(null);
  }, []);

  const logout = useCallback(
    async (expiredReason?: string) => {
      clearEntraJwtSession();
      setJwt(null);
      setJwtRemainingSeconds(null);
      setCurrentUser(INITIAL_UNAUTHENTICATED_USER);
      setIsAuthenticated(false);
      setIsLoggingIn(false);

      void terminateEntraSessionOnServer(envConfig.apiBaseUrl, csrfToken);

      if (expiredReason) {
        setLastAuthEvent({
          type: 'session_expired',
          message: expiredReason,
          errorScope: 'Expiración JWT (claim exp)',
        });
      } else {
        setLastAuthEvent({
          type: 'logout',
          message: 'Sesión de Entra ID cerrada correctamente.',
        });
      }
    },
    [csrfToken, envConfig.apiBaseUrl]
  );

  // Inicialización automática: procesa callback OIDC PKCE o revalida el JWT activo en sessionStorage
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const msalResult = await handleEntraRedirectIfPresent(
          envConfig.apiBaseUrl,
          envConfig.defaultTenantId,
          envConfig.defaultClientId,
          csrfToken
        );
        if (!active) return;

        if (msalResult) {
          setCurrentUser(msalResult.account);
          setJwt(msalResult.jwt);
          setIsAuthenticated(true);
          setLastAuthEvent({
            type: 'login_success',
            message: `Sesión iniciada como ${msalResult.account.fullName} · Rol JWT: ${msalResult.account.roleLabel}`,
          });
          setIsInitializingAuth(false);
          return;
        }

        const existingJwt = getSavedEntraJwt();
        if (existingJwt) {
          const decoded = decodeEntraJwt(existingJwt);
          const nowSec = Math.floor(Date.now() / 1000);
          if (decoded?.exp && decoded.exp <= nowSec) {
            clearEntraJwtSession();
            setIsInitializingAuth(false);
            return;
          }

          try {
            const verifiedSession = await verifyJwtSessionWithBackend(
              envConfig.apiBaseUrl,
              existingJwt,
              csrfToken
            );
            if (!active) return;
            setCurrentUser(verifiedSession.account);
            setJwt(verifiedSession.jwt);
            setIsAuthenticated(true);
          } catch {
            clearEntraJwtSession();
          }
        }
      } catch (err) {
        if (!active) return;
        clearEntraJwtSession();
        const msg =
          err instanceof Error ? err.message : 'Error al validar sesión de Microsoft Entra ID';
        const scopeLabel =
          err instanceof EntraAuthHttpError
            ? err.status === 403
              ? `Autorización RBAC (${err.code})`
              : `Autenticación JWKS/OIDC (${err.code})`
            : 'Intercambio OAuth / Permisos Entra ID';

        setLastAuthEvent({
          type: 'auth_error',
          message: msg,
          errorScope: scopeLabel,
        });
      } finally {
        if (active) {
          setIsInitializingAuth(false);
        }
      }
    })();

    return () => {
      active = false;
    };
  }, [csrfToken, envConfig.apiBaseUrl, envConfig.defaultClientId, envConfig.defaultTenantId]);

  // Monitor reactivo del claim `exp` del JWT: actualiza cuenta regresiva y cierra sesión automáticamente al expirar
  useEffect(() => {
    if (!isAuthenticated || !jwt) {
      setJwtRemainingSeconds(null);
      return undefined;
    }

    const decoded = decodeEntraJwt(jwt);
    const expSec = decoded?.exp;
    if (!expSec) {
      setJwtRemainingSeconds(null);
      return undefined;
    }

    const updateCountdown = () => {
      const remaining = expSec - Math.floor(Date.now() / 1000);
      if (remaining <= 0) {
        void logout(
          'Su token JWT de Microsoft Entra ID ha expirado (claim exp vencido). Inicie sesión nuevamente.'
        );
      } else {
        setJwtRemainingSeconds(remaining);
      }
    };

    updateCountdown();
    const intervalId = window.setInterval(updateCountdown, 15_000);
    return () => window.clearInterval(intervalId);
  }, [isAuthenticated, jwt, logout]);

  const loginWithEntraRedirect = useCallback(
    async (tenantId: string, clientId: string) => {
      try {
        setIsLoggingIn(true);
        await startEntraMsalLoginRedirect(tenantId, clientId);
      } catch (err) {
        setIsLoggingIn(false);
        setLastAuthEvent({
          type: 'auth_error',
          message:
            err instanceof Error
              ? err.message
              : 'No fue posible iniciar la redirección OIDC con Entra ID.',
          errorScope: 'Configuración OIDC Cliente',
        });
      }
    },
    []
  );

  const loginWithRawJwt = useCallback(
    async (rawJwt: string): Promise<boolean> => {
      try {
        setIsLoggingIn(true);
        const verified = await verifyJwtSessionWithBackend(
          envConfig.apiBaseUrl,
          rawJwt,
          csrfToken
        );
        setCurrentUser(verified.account);
        setJwt(verified.jwt);
        setIsAuthenticated(true);
        setIsLoggingIn(false);
        setLastAuthEvent({
          type: 'login_success',
          message: `JWT verificado criptográficamente: ${verified.account.fullName} (${verified.account.roleLabel}).`,
        });
        return true;
      } catch (err) {
        setIsLoggingIn(false);
        clearEntraJwtSession();
        const msg =
          err instanceof Error
            ? err.message
            : 'Error al validar el token JWT contra el Backend.';
        const scopeLabel =
          err instanceof EntraAuthHttpError
            ? err.status === 403
              ? `Autorización App Role (${err.code})`
              : `Autenticación JWKS (${err.code})`
            : 'Validación JWT en Servidor';

        setLastAuthEvent({
          type: 'auth_error',
          message: msg,
          errorScope: scopeLabel,
        });
        return false;
      }
    },
    [csrfToken, envConfig.apiBaseUrl]
  );

  // Evaluación dinámica de permisos combinando el claim `roles` del JWT en memoria + permisos verificados por el Backend
  const effectivePermissions = useMemo<Set<AppPermission>>(() => {
    if (!isAuthenticated || !jwt) {
      return new Set();
    }
    const decoded = decodeEntraJwt(jwt);
    const jwtRole = resolveAppRoleFromJwtRoles(decoded?.roles);
    if (!jwtRole) {
      return new Set();
    }

    if (currentUser.grantedPermissions && currentUser.grantedPermissions.length > 0) {
      return new Set(currentUser.grantedPermissions);
    }
    return new Set(FALLBACK_PERMISSIONS_BY_ROLE[jwtRole] || []);
  }, [currentUser.grantedPermissions, isAuthenticated, jwt]);

  const hasPermission = useCallback(
    (permission: AppPermission): boolean => {
      return isAuthenticated && effectivePermissions.has(permission);
    },
    [effectivePermissions, isAuthenticated]
  );

  const hasAnyRole = useCallback(
    (...roles: RoleCode[]): boolean => {
      if (!isAuthenticated || !jwt) return false;
      const decoded = decodeEntraJwt(jwt);
      const jwtRole = resolveAppRoleFromJwtRoles(decoded?.roles) || currentUser.roleCode;
      return roles.includes(jwtRole);
    },
    [currentUser.roleCode, isAuthenticated, jwt]
  );

  const isReadOnlyAuditor =
    isAuthenticated && currentUser.roleCode === 'Auditor_Lectura';

  const contextValue = useMemo<AuthContextValue>(
    () => ({
      isAuthenticated,
      isInitializingAuth,
      isLoggingIn,
      currentUser,
      jwt,
      csrfToken,
      jwtRemainingSeconds,
      isReadOnlyAuditor,
      lastAuthEvent,
      clearAuthEvent,
      hasPermission,
      hasAnyRole,
      loginWithEntraRedirect,
      loginWithRawJwt,
      logout,
    }),
    [
      clearAuthEvent,
      csrfToken,
      currentUser,
      hasAnyRole,
      hasPermission,
      isAuthenticated,
      isInitializingAuth,
      isLoggingIn,
      isReadOnlyAuditor,
      jwt,
      jwtRemainingSeconds,
      lastAuthEvent,
      loginWithEntraRedirect,
      loginWithRawJwt,
      logout,
    ]
  );

  return <AuthContext.Provider value={contextValue}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth debe utilizarse dentro de un <AuthProvider>.');
  }
  return ctx;
}

interface CanProps {
  permission?: AppPermission;
  roles?: RoleCode[];
  fallback?: React.ReactNode;
  children: React.ReactNode;
}

/**
 * Componente declarativo de autorización en interfaz gráfica basado en los claims y permisos del JWT activo.
 */
export function Can({ permission, roles, fallback = null, children }: CanProps) {
  const { hasPermission, hasAnyRole } = useAuth();

  if (permission && !hasPermission(permission)) {
    return <>{fallback}</>;
  }
  if (roles && roles.length > 0 && !hasAnyRole(...roles)) {
    return <>{fallback}</>;
  }

  return <>{children}</>;
}
