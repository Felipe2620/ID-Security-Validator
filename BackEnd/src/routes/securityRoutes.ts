import { Router } from 'express';
import {
  executeRemediationAndAudit,
  exchangeEntraAuthCode,
  getAuditLogsAndScoreHistory,
  getAuthenticatedProfile,
  getRbacAndJwksMetadata,
  probeLiveTenantJwks,
  scanTenantAndPersist,
  verifyTenantConnection,
} from '../controllers/securityController';
import { authenticateEntraJwt } from '../middlewares/authenticationMiddleware';
import {
  authorizeRoles,
  requireAnyAppRole,
} from '../middlewares/authorizationMiddleware';
import { authEndpointRateLimiter } from '../middlewares/securityHardeningMiddleware';

const router = Router();

// 0. Metadatos públicos y prueba en vivo de llaves JWKS (?appid=<CLIENT_ID>) contra Microsoft Entra ID
router.get('/auth/metadata', authEndpointRateLimiter, getRbacAndJwksMetadata);
router.get('/auth/jwks-probe', authEndpointRateLimiter, probeLiveTenantJwks);

// 1. Intercambio OAuth 2.0 Authorization Code + PKCE por JWT de nuestra API (api://<CLIENT_ID>/access_as_user)
//    Valida criptográficamente el access_token recibido contra JWKS antes de entregarlo.
router.post('/auth/exchange-code', authEndpointRateLimiter, exchangeEntraAuthCode);

// 1b. Cierre seguro de sesión instruyendo al navegador limpiar almacenamiento del origen (Clear-Site-Data)
router.post('/auth/logout', authEndpointRateLimiter, (_req, res) => {
  res.setHeader('Clear-Site-Data', '"cookies", "storage", "cache"');
  return res.status(200).json({
    status: 'success',
    message: 'Sesión finalizada y almacenamiento de origen limpiado.',
  });
});

// 2. Validación de sesión JWT (Middleware 1: Autenticación JWKS + Middleware 2: Autorización de App Role)
router.get(
  '/auth/me',
  authEndpointRateLimiter,
  authenticateEntraJwt,
  requireAnyAppRole,
  getAuthenticatedProfile
);

router.get(
  '/auth/admin-check',
  authEndpointRateLimiter,
  authenticateEntraJwt,
  authorizeRoles('Administrador_Global'),
  getAuthenticatedProfile
);

// 3. Gestión de Módulos y Conectividad del Tenant (Exclusivo Administrador_Global)
router.get(
  '/tenant/test-connection',
  authenticateEntraJwt,
  authorizeRoles('Administrador_Global'),
  verifyTenantConnection
);

// 4. Escaneo de Identidades contra Graph API + Persistencia en BD
//    Permitido para los 3 roles de aplicación (Lectura, Remediación y Global)
router.get(
  '/security/scan',
  authenticateEntraJwt,
  authorizeRoles(
    'Auditor_Lectura',
    'Administrador_Remediacion',
    'Administrador_Global'
  ),
  scanTenantAndPersist
);

// 5. Ejecución de Remediación Activa (Requerir MFA, Cerrar Sesión, Bloquear Usuario)
//    Restringido estrictamente a Administrador_Remediacion y Administrador_Global
router.post(
  '/security/remediate',
  authenticateEntraJwt,
  authorizeRoles('Administrador_Remediacion', 'Administrador_Global'),
  executeRemediationAndAudit
);

// 6. Consulta de Trazabilidad e Histórico en PostgreSQL
//    Permitido para los 3 roles de aplicación
router.get(
  '/security/audit-logs',
  authenticateEntraJwt,
  authorizeRoles(
    'Auditor_Lectura',
    'Administrador_Remediacion',
    'Administrador_Global'
  ),
  getAuditLogsAndScoreHistory
);

export default router;
