import { Request, Response, NextFunction } from 'express';
import passport from 'passport';
import { BearerStrategy, IBearerStrategyOption } from 'passport-azure-ad';
import dotenv from 'dotenv';
import { AuthenticatedEntraUser, EntraTokenPayload } from '../types/auth';

dotenv.config();

const tenantId = process.env.TENANT_ID?.trim() || '';
const clientId = process.env.CLIENT_ID?.trim() || '';
const configuredIssuer = process.env.AZURE_ISSUER?.trim() || '';

if (!tenantId || !clientId) {
  throw new Error(
    'Faltan TENANT_ID o CLIENT_ID en las variables de entorno para inicializar el middleware JWT de Entra ID.'
  );
}

// Soporta tokens v2.0 y v1.0 emitidos por el Tenant de Microsoft Entra ID
const validIssuers = Array.from(
  new Set(
    [
      configuredIssuer,
      `https://login.microsoftonline.com/${tenantId}/v2.0`,
      `https://sts.windows.net/${tenantId}/`,
    ].filter((iss) => iss.length > 0)
  )
);

// Soporta audiencias directas del Client ID o con prefijo de Application ID URI (api:// / spn:)
const validAudiences = [
  clientId,
  `api://${clientId}`,
  `spn:${clientId}`,
];

const bearerOptions: IBearerStrategyOption = {
  identityMetadata: `https://login.microsoftonline.com/${tenantId}/v2.0/.well-known/openid-configuration`,
  clientID: clientId,
  audience: validAudiences,
  issuer: validIssuers,
  validateIssuer: true,
  passReqToCallback: false,
  allowMultiAudiencesInToken: true,
  loggingLevel: 'warn',
  loggingNoPII: true,
  clockSkew: 300,
};

// Claims reconocidos como permiso de administración asignado desde Entra ID
const ADMIN_ACCEPTED_CLAIMS = [
  'admin',
  'administrator',
  'administrador',
  'global admin',
  'global administrator',
  'security administrator',
  'administrador_global',
  'administrador_remediacion',
  '62e90394-69f5-4237-9190-012177145e10', // Global Administrator WID
  '194ae4cb-b126-40b2-bd5b-6091b380977d', // Security Administrator WID
  '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', // Application Administrator WID
];

function extractNormalizedClaims(token: EntraTokenPayload): {
  roles: string[];
  scopes: string[];
  isAdmin: boolean;
} {
  const rawRoles = Array.isArray(token.roles)
    ? token.roles.filter((r): r is string => typeof r === 'string')
    : [];

  const rawScopes =
    typeof token.scp === 'string'
      ? token.scp
          .split(' ')
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  const rawWids = Array.isArray(token.wids)
    ? token.wids.filter((w): w is string => typeof w === 'string')
    : [];

  const combinedLower = [...rawRoles, ...rawScopes, ...rawWids].map((claim) =>
    claim.toLowerCase()
  );

  const isAdmin = combinedLower.some((claim) =>
    ADMIN_ACCEPTED_CLAIMS.includes(claim)
  );

  return {
    roles: rawRoles.length > 0 ? rawRoles : rawWids,
    scopes: rawScopes,
    isAdmin,
  };
}

passport.use(
  new BearerStrategy(bearerOptions, (token: EntraTokenPayload, done) => {
    try {
      if (!token || (!token.oid && !token.sub)) {
        return done(null, false, {
          message: 'El token JWT no contiene identificadores de sujeto (oid/sub) válidos.',
        });
      }

      const { roles, scopes, isAdmin } = extractNormalizedClaims(token);

      const upn =
        (typeof token.preferred_username === 'string' && token.preferred_username) ||
        (typeof token.upn === 'string' && token.upn) ||
        (typeof token.email === 'string' && token.email) ||
        String(token.sub || token.oid);

      const authenticatedUser: AuthenticatedEntraUser = {
        oid: String(token.oid || token.sub),
        upn,
        name: typeof token.name === 'string' && token.name ? token.name : upn,
        tenantId: String(token.tid || tenantId),
        roles,
        scopes,
        isAdmin,
        rawClaims: token,
      };

      return done(null, authenticatedUser, token);
    } catch (error) {
      return done(error instanceof Error ? error : new Error('Error al procesar claims del JWT'));
    }
  })
);

export const initializeAuthPassport = () => passport.initialize();

/**
 * Middleware de Autenticación:
 * Verifica que la petición incluya un header Authorization: Bearer <JWT> válido,
 * firmado por el Tenant de Microsoft Entra ID y vigente.
 */
export const authenticateEntraJwt = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      status: 'error',
      code: 'MISSING_BEARER_TOKEN',
      message:
        'Autenticación requerida: Debe enviar un token JWT de Microsoft Entra ID en la cabecera Authorization: Bearer <token>.',
    });
  }

  passport.authenticate(
    'oauth-bearer',
    { session: false },
    (err: Error | null, user?: unknown, info?: unknown) => {
      if (err) {
        console.error('❌ Error en validación de JWT contra Entra ID:', err.message);
        return res.status(401).json({
          status: 'error',
          code: 'TOKEN_VALIDATION_ERROR',
          message: 'Error al validar la firma o metadatos del token JWT de Entra ID.',
          technical_reason: err.message,
        });
      }

      if (!user) {
        const infoReason =
          typeof info === 'string'
            ? info
            : typeof info === 'object' && info !== null && 'message' in info
            ? String((info as { message: unknown }).message)
            : 'Token expirado, audiencia inválida o emisor no reconocido.';

        return res.status(401).json({
          status: 'error',
          code: 'INVALID_OR_EXPIRED_JWT',
          message: 'El token JWT proporcionado no es válido o ha expirado.',
          technical_reason: infoReason,
        });
      }

      req.authUser = user as AuthenticatedEntraUser;
      return next();
    }
  )(req, res, next);
};

/**
 * Middleware de Autorización (RBAC):
 * Verifica que el JWT autenticado contenga el claim "Admin" (en `roles` o `scp`)
 * asignado desde los permisos de la aplicación en Microsoft Entra ID.
 */
export const requireAdminClaim = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const authUser = req.authUser;

  if (!authUser) {
    return res.status(401).json({
      status: 'error',
      code: 'UNAUTHENTICATED_CONTEXT',
      message: 'No existe una sesión autenticada válida en la solicitud.',
    });
  }

  if (!authUser.isAdmin) {
    return res.status(403).json({
      status: 'error',
      code: 'FORBIDDEN_ADMIN_CLAIM_REQUIRED',
      message:
        'Acceso denegado: Su token JWT de Entra ID no cuenta con el permiso "Admin" requerido en sus claims.',
      details: {
        user: authUser.upn,
        required_claim: 'Admin',
        current_roles: authUser.roles,
        current_scopes: authUser.scopes,
      },
    });
  }

  return next();
};

/**
 * Middleware combinado listo para proteger endpoints críticos de seguridad:
 * 1. Valida firma y vigencia del JWT de Entra ID
 * 2. Exige el claim "Admin" en el token
 */
export const protectWithEntraAdmin = [authenticateEntraJwt, requireAdminClaim];
