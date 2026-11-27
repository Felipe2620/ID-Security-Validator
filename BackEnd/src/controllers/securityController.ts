import { Request, Response } from 'express';
import { pool } from '../config/db';
import {
  EntraGraphService,
  RemediationActionCode,
} from '../services/entraGraphService';

const ACTION_LABELS: Record<string, string> = {
  ENFORCE_MFA: 'Requerir MFA Forzoso',
  REVOKE_SESSION: 'Cerrar Sesión Activa',
  DISABLE_ACCOUNT: 'Bloquear Usuario en Entra ID',
  RESET_PASSWORD: 'Restablecer Contraseña',
  TENANT_SCAN: 'Escaneo de Perímetro Entra ID (Graph API)',
};

const VALID_MVP_ACTIONS: RemediationActionCode[] = [
  'ENFORCE_MFA',
  'REVOKE_SESSION',
  'DISABLE_ACCOUNT',
];

async function fetchFormattedAuditAndScores() {
  const logsResult = await pool.query(
    `SELECT id, adm_usr, usr_role, act_code, tgt_usr, details, created_at
     FROM app_audit_logs
     ORDER BY created_at DESC
     LIMIT 50`
  );

  // Obtenemos los últimos 12 cortes ordenados cronológicamente
  const scoreResult = await pool.query(
    `SELECT id, no_mfa_cnt, total_usrs, scan_dt
     FROM (
       SELECT id, no_mfa_cnt, total_usrs, scan_dt
       FROM sec_score_hist
       ORDER BY scan_dt DESC, id DESC
       LIMIT 12
     ) sub
     ORDER BY scan_dt ASC, id ASC`
  );

  const formattedLogs = logsResult.rows.map((row) => ({
    id: row.id,
    created_at:
      new Date(row.created_at).toISOString().replace('T', ' ').substring(0, 19) +
      ' UTC',
    adm_usr: row.adm_usr,
    adm_name: row.details?.adminName || row.adm_usr,
    usr_role: row.usr_role || 'Administrador_Global',
    act_code: row.act_code,
    actionLabel: ACTION_LABELS[row.act_code] || row.act_code,
    tgt_usr: row.tgt_usr,
    details: {
      ip: row.details?.ip,
      httpStatus: row.details?.httpStatus || 'Exitoso',
      graphEndpoint: row.details?.graphEndpoint || 'Microsoft Graph API',
    },
  }));

  const formattedScores = scoreResult.rows.map((row, idx) => {
    const total = Math.max(1, Number(row.total_usrs) || 1);
    const noMfa = Number(row.no_mfa_cnt) || 0;
    const pct = Math.max(0, Math.min(100, Math.round(((total - noMfa) / total) * 100)));
    const dateStr = new Date(row.scan_dt).toISOString().substring(0, 10);
    return {
      label: `Corte #${idx + 1}`,
      scorePct: pct,
      no_mfa_cnt: noMfa,
      total_usrs: Number(row.total_usrs) || 0,
      scan_dt: dateStr,
    };
  });

  return { formattedLogs, formattedScores };
}

export const verifyTenantConnection = async (req: Request, res: Response) => {
  try {
    const result = await EntraGraphService.testConnection();

    return res.status(200).json({
      status: 'success',
      message: 'Conexión exitosa entre Backend y Tenant de Microsoft Entra ID',
      details: {
        organization: result.organizationName,
        tenant_id: result.tenantId,
        authenticated_admin: req.authUser?.upn || null,
        roles: req.authUser?.roles || [],
      },
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error desconocido';
    console.error('❌ Error autenticando contra Entra ID:', errMsg);

    return res.status(500).json({
      status: 'error',
      message: 'No se pudo establecer conexión con el Tenant',
      technical_reason: errMsg,
    });
  }
};

export const getAuthenticatedProfile = (req: Request, res: Response) => {
  if (!req.authUser) {
    return res.status(401).json({
      status: 'error',
      code: 'UNAUTHENTICATED',
      message: 'No se encontró contexto de usuario autenticado.',
    });
  }

  return res.status(200).json({
    status: 'success',
    message: 'Token JWT validado correctamente contra Microsoft Entra ID.',
    user: {
      oid: req.authUser.oid,
      upn: req.authUser.upn,
      name: req.authUser.name,
      tenantId: req.authUser.tenantId,
      roles: req.authUser.roles,
      scopes: req.authUser.scopes,
      isAdmin: req.authUser.isAdmin,
    },
  });
};

/**
 * POST /api/auth/exchange-code
 * Intercambia el Authorization Code recibido de Entra ID por tokens JWT (id_token y access_token).
 */
export const exchangeEntraAuthCode = async (req: Request, res: Response) => {
  try {
    const { code, codeVerifier, redirectUri } = req.body as {
      code?: string;
      codeVerifier?: string;
      redirectUri?: string;
    };

    if (!code) {
      return res.status(400).json({
        status: 'error',
        message: 'El parámetro "code" es requerido para intercambiar el token.',
      });
    }

    const tenantId = process.env.TENANT_ID?.trim() || '';
    const clientId = process.env.CLIENT_ID?.trim() || '';
    const clientSecret = process.env.CLIENT_SECRET?.trim() || '';

    const tokenEndpoint = `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`;

    const bodyParams = new URLSearchParams({
      client_id: clientId,
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri || 'http://localhost:3000',
    });

    if (clientSecret) {
      bodyParams.append('client_secret', clientSecret);
    }
    if (codeVerifier) {
      bodyParams.append('code_verifier', codeVerifier);
    }

    const tokenRes = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: bodyParams.toString(),
    });

    const tokenData = (await tokenRes.json()) as Record<string, unknown>;

    if (!tokenRes.ok) {
      console.warn('⚠️ Error en token endpoint de Microsoft Entra ID:', tokenData);
      return res.status(tokenRes.status).json({
        status: 'error',
        message:
          typeof tokenData.error_description === 'string'
            ? tokenData.error_description
            : typeof tokenData.error === 'string'
            ? tokenData.error
            : 'Error intercambiando el código de autorización con Entra ID',
        details: tokenData,
      });
    }

    return res.status(200).json({
      status: 'success',
      idToken: tokenData.id_token,
      accessToken: tokenData.access_token,
      tokenType: tokenData.token_type,
      expiresIn: tokenData.expires_in,
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error desconocido';
    console.error('❌ Error en exchangeEntraAuthCode:', errMsg);
    return res.status(500).json({
      status: 'error',
      message: 'Fallo interno al procesar el intercambio de código con Microsoft Entra ID.',
      technical_reason: errMsg,
    });
  }
};

/**
 * GET /api/security/scan
 * 1. Escanea identidades y métodos MFA reales en Microsoft Graph API.
 * 2. Cruza con remediaciones previas registradas en PostgreSQL (`app_audit_logs`).
 * 3. Guarda corte en `sec_score_hist` y devuelve identidades, KPIs, bitácora e histórico.
 */
export const scanTenantAndPersist = async (req: Request, res: Response) => {
  try {
    const adminUpn = req.authUser?.upn || 'admin@entraid.local';
    const adminName = req.authUser?.name || adminUpn;

    const scanResult = await EntraGraphService.scanTenantDirectory();

    // 1. Consultar remediaciones ya ejecutadas en PostgreSQL para mantener su estado mitigado
    const remediatedByTarget = new Map<string, Set<string>>();
    try {
      const remLogs = await pool.query(
        `SELECT LOWER(tgt_usr) AS target_key, act_code
         FROM app_audit_logs
         WHERE act_code IN ('ENFORCE_MFA', 'REVOKE_SESSION', 'DISABLE_ACCOUNT')`
      );
      for (const row of remLogs.rows) {
        const key = String(row.target_key || '').trim();
        if (!key) continue;
        if (!remediatedByTarget.has(key)) {
          remediatedByTarget.set(key, new Set());
        }
        remediatedByTarget.get(key)!.add(String(row.act_code));
      }
    } catch (remErr) {
      console.warn('⚠️ Aviso al consultar remediaciones previas en PostgreSQL:', remErr);
    }

    // 2. Reconciliar identidades escaneadas con las remediaciones registradas en BD
    const reconciledIdentities = scanResult.identities.map((identity) => {
      const actionsApplied =
        remediatedByTarget.get(identity.email.toLowerCase()) ||
        remediatedByTarget.get(identity.id.toLowerCase());

      if (!actionsApplied || actionsApplied.size === 0) {
        return identity;
      }

      const mfaEnforcedInDb = actionsApplied.has('ENFORCE_MFA');
      const actionMatched =
        actionsApplied.has(identity.actionCode) ||
        actionsApplied.has('DISABLE_ACCOUNT') ||
        mfaEnforcedInDb;

      return {
        ...identity,
        remediated: identity.remediated || actionMatched,
        mfaStatus: mfaEnforcedInDb ? ('Configurado' as const) : identity.mfaStatus,
      };
    });

    // 3. Recalcular KPIs reales de vulnerabilidades pendientes tras reconciliación
    const sinMfaPending = reconciledIdentities.filter(
      (u) => u.mfaStatus === 'Pendiente' && !u.remediated
    ).length;
    const riskSessionsPending = reconciledIdentities.filter(
      (u) => u.riskType === 'critical' && !u.remediated
    ).length;
    const inactivePending = reconciledIdentities.filter(
      (u) => u.riskType === 'inactive' && !u.remediated
    ).length;

    // 4. Guardar corte histórico en sec_score_hist
    try {
      await pool.query(
        `INSERT INTO sec_score_hist (no_mfa_cnt, total_usrs) VALUES ($1, $2)`,
        [sinMfaPending, scanResult.totalIdentities]
      );
    } catch (dbErr) {
      console.warn('⚠️ Error al insertar en sec_score_hist:', dbErr);
    }

    // 5. Registrar evento de escaneo en app_audit_logs
    let insertedAuditLog = null;
    try {
      const auditDetails = {
        httpStatus: 'Completado',
        graphEndpoint: 'GET /users + /authentication/methods (Graph API)',
        adminName,
        totalScanned: scanResult.totalIdentities,
      };

      const insertRes = await pool.query(
        `INSERT INTO app_audit_logs (adm_usr, usr_role, act_code, tgt_usr, details)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, adm_usr, usr_role, act_code, tgt_usr, details, created_at`,
        [
          adminUpn,
          'Administrador_Global',
          'TENANT_SCAN',
          `Directorio Entra ID (${scanResult.totalIdentities} usuarios)`,
          JSON.stringify(auditDetails),
        ]
      );

      const row = insertRes.rows[0];
      if (row) {
        insertedAuditLog = {
          id: row.id,
          created_at:
            new Date(row.created_at).toISOString().replace('T', ' ').substring(0, 19) +
            ' UTC',
          adm_usr: row.adm_usr,
          adm_name: adminName,
          usr_role: 'Administrador_Global',
          act_code: 'TENANT_SCAN',
          actionLabel: ACTION_LABELS.TENANT_SCAN,
          tgt_usr: row.tgt_usr,
          details: row.details,
        };
      }
    } catch (dbErr) {
      console.warn('⚠️ Error al insertar escaneo en app_audit_logs:', dbErr);
    }

    // 6. Consultar el historial actualizado de PostgreSQL (logs y cortes de puntaje)
    let auditLogsList = insertedAuditLog ? [insertedAuditLog] : [];
    let scoreHistoryList: Array<{
      label: string;
      scorePct: number;
      no_mfa_cnt: number;
      total_usrs: number;
      scan_dt: string;
    }> = [];

    try {
      const { formattedLogs, formattedScores } = await fetchFormattedAuditAndScores();
      auditLogsList = formattedLogs;
      scoreHistoryList = formattedScores;
    } catch (histErr) {
      console.warn('⚠️ Aviso al obtener historial tras escaneo:', histErr);
    }

    return res.status(200).json({
      status: 'success',
      message: 'Escaneo de Microsoft Entra ID completado y sincronizado con PostgreSQL.',
      kpis: {
        totalIdentities: scanResult.totalIdentities,
        sinMfa: sinMfaPending,
        riskSessions: riskSessionsPending,
        inactiveAccounts: inactivePending,
      },
      identities: reconciledIdentities,
      auditLog: insertedAuditLog,
      auditLogs: auditLogsList,
      scoreHistory: scoreHistoryList,
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error desconocido en Graph API';
    console.error('❌ Error durante el escaneo del Tenant:', errMsg);

    let friendlyReason = errMsg;
    if (
      errMsg.includes('Authorization_RequestDenied') ||
      errMsg.includes('Insufficient privileges') ||
      errMsg.includes('Forbidden')
    ) {
      friendlyReason =
        'Permisos insuficientes en Microsoft Graph API: Verifique que User.Read.All y UserAuthenticationMethod.Read.All (Aplicación) tengan consentimiento de administrador.';
    }

    return res.status(500).json({
      status: 'error',
      message: 'No se pudo completar el escaneo del directorio en Microsoft Graph API.',
      technical_reason: friendlyReason,
    });
  }
};

/**
 * POST /api/security/remediate
 * Ejecuta una remediación del MVP (ENFORCE_MFA, REVOKE_SESSION, DISABLE_ACCOUNT)
 * contra Microsoft Graph API, guarda la trazabilidad en `app_audit_logs`
 * y actualiza la evolución en `sec_score_hist`.
 */
export const executeRemediationAndAudit = async (req: Request, res: Response) => {
  try {
    const { targetUserId, targetUserEmail, actionCode, ip } = req.body as {
      targetUserId?: string;
      targetUserEmail?: string;
      actionCode?: RemediationActionCode;
      ip?: string;
    };

    if (!actionCode || !VALID_MVP_ACTIONS.includes(actionCode)) {
      return res.status(400).json({
        status: 'error',
        message:
          'Acción de remediación inválida. Valores permitidos en el MVP: ENFORCE_MFA, REVOKE_SESSION, DISABLE_ACCOUNT.',
      });
    }

    const targetIdentifier = (targetUserId || targetUserEmail || '').trim();
    const targetUpnDisplay = (targetUserEmail || targetUserId || '').trim();

    if (!targetIdentifier) {
      return res.status(400).json({
        status: 'error',
        message: 'Debe especificar targetUserId o targetUserEmail para aplicar la remediación.',
      });
    }

    const adminUpn = req.authUser?.upn || 'admin@entraid.local';
    const adminName = req.authUser?.name || adminUpn;

    // 1. Ejecutar acción en Microsoft Graph API
    const graphOutcome = await EntraGraphService.executeRemediation(
      targetIdentifier,
      actionCode
    );

    // 2. Registrar trazabilidad en PostgreSQL (app_audit_logs)
    const detailsPayload = {
      ip: ip || req.ip || 'Graph API Direct',
      httpStatus: graphOutcome.httpStatus,
      graphEndpoint: graphOutcome.graphEndpoint,
      executedInGraph: graphOutcome.executedInGraph,
      detailMessage: graphOutcome.detailMessage,
      adminName,
    };

    const insertRes = await pool.query(
      `INSERT INTO app_audit_logs (adm_usr, usr_role, act_code, tgt_usr, details)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, adm_usr, usr_role, act_code, tgt_usr, details, created_at`,
      [
        adminUpn,
        'Administrador_Global',
        actionCode,
        targetUpnDisplay,
        JSON.stringify(detailsPayload),
      ]
    );

    const row = insertRes.rows[0];
    const auditLogEntry = {
      id: row.id,
      created_at:
        new Date(row.created_at).toISOString().replace('T', ' ').substring(0, 19) +
        ' UTC',
      adm_usr: row.adm_usr,
      adm_name: adminName,
      usr_role: 'Administrador_Global',
      act_code: row.act_code,
      actionLabel: ACTION_LABELS[actionCode] || actionCode,
      tgt_usr: row.tgt_usr,
      details: row.details,
    };

    // 3. Si la remediación reduce usuarios sin MFA (ENFORCE_MFA o DISABLE_ACCOUNT), actualizar sec_score_hist
    let scoreHistoryList = undefined;
    try {
      if (actionCode === 'ENFORCE_MFA' || actionCode === 'DISABLE_ACCOUNT') {
        await pool.query(
          `UPDATE sec_score_hist
           SET no_mfa_cnt = GREATEST(0, no_mfa_cnt - 1)
           WHERE id = (SELECT id FROM sec_score_hist ORDER BY scan_dt DESC, id DESC LIMIT 1)`
        );
      }
      const { formattedScores } = await fetchFormattedAuditAndScores();
      scoreHistoryList = formattedScores;
    } catch (scoreErr) {
      console.warn('⚠️ Aviso al actualizar sec_score_hist tras remediación:', scoreErr);
    }

    return res.status(200).json({
      status: 'success',
      message: graphOutcome.detailMessage,
      executedInGraph: graphOutcome.executedInGraph,
      auditLog: auditLogEntry,
      scoreHistory: scoreHistoryList,
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error desconocido';
    console.error('❌ Error al ejecutar remediación y auditoría:', errMsg);
    return res.status(500).json({
      status: 'error',
      message: 'No fue posible completar la acción de remediación.',
      technical_reason: errMsg,
    });
  }
};

/**
 * GET /api/security/audit-logs
 * Obtiene la trazabilidad real almacenada en PostgreSQL (`app_audit_logs` y `sec_score_hist`)
 */
export const getAuditLogsAndScoreHistory = async (_req: Request, res: Response) => {
  try {
    const { formattedLogs, formattedScores } = await fetchFormattedAuditAndScores();

    return res.status(200).json({
      status: 'success',
      auditLogs: formattedLogs,
      scoreHistory: formattedScores,
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error al consultar PostgreSQL';
    return res.status(500).json({
      status: 'error',
      message: 'Error consultando registros de auditoría en PostgreSQL.',
      technical_reason: errMsg,
    });
  }
};
