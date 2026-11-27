import { Router } from 'express';
import {
  executeRemediationAndAudit,
  exchangeEntraAuthCode,
  getAuditLogsAndScoreHistory,
  getAuthenticatedProfile,
  scanTenantAndPersist,
  verifyTenantConnection,
} from '../controllers/securityController';
import {
  authenticateEntraJwt,
  protectWithEntraAdmin,
} from '../middlewares/authMiddleware';

const router = Router();

// 1. Perfil y validación de claims del JWT de Entra ID
router.get('/auth/me', authenticateEntraJwt, getAuthenticatedProfile);
router.get('/auth/admin-check', ...protectWithEntraAdmin, getAuthenticatedProfile);

// Intercambio público de Authorization Code por Tokens JWT (vía servidor con Client Secret)
router.post('/auth/exchange-code', exchangeEntraAuthCode);

// 2. Conectividad del Tenant (Requiere rol "Admin" en el JWT)
router.get('/tenant/test-connection', ...protectWithEntraAdmin, verifyTenantConnection);

// 3. Escaneo de Identidades contra Graph API + Persistencia en BD (Requiere rol "Admin")
router.get('/security/scan', ...protectWithEntraAdmin, scanTenantAndPersist);

// 4. Ejecución de Remediación MVP (Requerir MFA, Cerrar Sesión, Bloquear Usuario) + Trazabilidad en BD
router.post('/security/remediate', ...protectWithEntraAdmin, executeRemediationAndAudit);

// 5. Consulta de Trazabilidad e Histórico en PostgreSQL
router.get('/security/audit-logs', ...protectWithEntraAdmin, getAuditLogsAndScoreHistory);

export default router;
