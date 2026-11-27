import { Request, Response, NextFunction } from 'express';
import {
  AuthenticatedEntraUser,
  EntraTokenPayload,
  VerifiedTokenMetadata,
} from '../types/auth';
import {
  EntraJwksVerifier,
  getDefaultEntraJwksVerifier,
  JwtVerificationError,
} from '../services/entraJwksVerifier';
import { evaluateTenantAppRoles } from './authorizationMiddleware';

export function buildAuthenticatedUserFromVerifiedToken(
  payload: EntraTokenPayload,
  metadata: VerifiedTokenMetadata
): AuthenticatedEntraUser {
  const rawRoles = Array.isArray(payload.roles)
    ? payload.roles
        .filter((r): r is string => typeof r === 'string')
        .map((r) => r.trim())
        .filter(Boolean)
    : [];

  const rawScopes =
    typeof payload.scp === 'string'
      ? payload.scp
          .split(' ')
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  const oid = String(payload.oid || payload.sub || '').trim();
  const sub = String(payload.sub || payload.oid || '').trim();

  const upn =
    (typeof payload.preferred_username === 'string' &&
      payload.preferred_username.trim()) ||
    (typeof payload.upn === 'string' && payload.upn.trim()) ||
    (typeof payload.email === 'string' && payload.email.trim()) ||
    oid;

  const name =
    typeof payload.name === 'string' && payload.name.trim()
      ? payload.name.trim()
      : upn;

  const roleEvaluation = evaluateTenantAppRoles(rawRoles);

  return {
    oid,
    sub,
    upn,
    name,
    tenantId: metadata.tenantId,
    roles: rawRoles,
    scopes: rawScopes,
    appRole: roleEvaluation.appRole,
    roleLabel: roleEvaluation.roleLabel,
    permissions: roleEvaluation.permissions,
    permissionFlags: roleEvaluation.permissionFlags,
    isAdmin: roleEvaluation.isAdmin,
    tokenMeta: metadata,
    rawClaims: payload,
  };
}

/**
 * Fábrica del Middleware #1 (Autenticación OIDC / JWT):
 * Valida exclusivamente la autenticidad e integridad del token:
 * - Cabecera HTTP `Authorization: Bearer <JWT>`
 * - Firma digital asimétrica RS256 contra el endpoint JWKS oficial del Tenant
 * - Emisor (`iss`) y aislamiento de directorio (`tid`)
 * - Receptor (`aud` === CLIENT_ID)
 * - Vigencia temporal (`exp`, `nbf`, `iat`)
 *
 * No aplica decisiones de autorización por rol (eso le corresponde a `authorizationMiddleware.ts`).
 */
export function createAuthenticationMiddleware(customVerifier?: EntraJwksVerifier) {
  return async (req: Request, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || typeof authHeader !== 'string') {
      return res.status(401).json({
        status: 'error',
        code: 'MISSING_BEARER_TOKEN',
        message:
          'Autenticación requerida: Debe enviar un token JWT de Microsoft Entra ID en la cabecera Authorization: Bearer <token>.',
      });
    }

    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (!match || !match[1]) {
      return res.status(401).json({
        status: 'error',
        code: 'INVALID_AUTH_HEADER_FORMAT',
        message:
          'Formato de cabecera inválido: Utilice el esquema estándar "Authorization: Bearer <JWT>".',
      });
    }

    const rawJwt = match[1].trim();

    try {
      const verifier = customVerifier ?? getDefaultEntraJwksVerifier();
      const { payload, metadata } = await verifier.verifyJwt(rawJwt);

      req.authUser = buildAuthenticatedUserFromVerifiedToken(payload, metadata);
      return next();
    } catch (error: unknown) {
      if (error instanceof JwtVerificationError) {
        return res.status(error.statusCode).json({
          status: 'error',
          code: error.code,
          message: error.message,
          details: error.details,
        });
      }

      const fallbackMsg =
        error instanceof Error
          ? error.message
          : 'Error inesperado al verificar el token JWT.';
      console.error('❌ Error interno en authenticateEntraJwt:', fallbackMsg);

      return res.status(401).json({
        status: 'error',
        code: 'TOKEN_VALIDATION_ERROR',
        message: 'No fue posible validar criptográficamente el token JWT contra Entra ID.',
        technical_reason: fallbackMsg,
      });
    }
  };
}

/**
 * Middleware #1 listo para usar en rutas Express con la configuración JWKS del entorno.
 */
export const authenticateEntraJwt = createAuthenticationMiddleware();
