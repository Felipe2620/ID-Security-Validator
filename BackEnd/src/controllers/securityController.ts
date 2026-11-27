import { Request, Response } from 'express';
import { pool } from '../config/db';
import { buildAuthenticatedUserFromVerifiedToken } from '../middlewares/authenticationMiddleware';
import { getSupportedAppRolesCatalog } from '../middlewares/authorizationMiddleware';
import {
  EntraGraphService,
  RemediationActionCode,
} from '../services/entraGraphService';
import { getDefaultEntraJwksVerifier } from '../services/entraJwksVerifier';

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

function isSafeRedirectUri(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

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

export const getRbacAndJwksMetadata = (_req: Request, res: Response) => {
  const verifierSummary = getDefaultEntraJwksVerifier().getPublicConfigSummary();
  return res.status(200).json({
    status: 'success',
    oidcVerification: verifierSummary,
    supportedAppRoles: getSupportedAppRolesCatalog(),
  });
};

export const probeLiveTenantJwks = async (_req: Request, res: Response) => {
  try {
    const probeResult = await getDefaultEntraJwksVerifier().probeLiveJwksEndpoint();
    return res.status(200).json({
      status: 'success',
      message:
        'Llaves públicas de firma JWKS obtenidas y cacheadas exitosamente desde Microsoft Entra ID.',
      jwks: probeResult,
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error consultando JWKS';
    return res.status(502).json({
      status: 'error',
      code: 'JWKS_PROBE_FAILED',
      message: 'No fue posible descargar las llaves públicas JWKS del Tenant en Entra ID.',
      technical_reason: errMsg,
    });
  }
};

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
        app_role: req.authUser?.appRole || null,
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
    message:
      'Token JWT verificado criptográficamente (JWKS RS256, Emisor, Receptor) y autorizado por App Role del Tenant.',
    user: {
      oid: req.authUser.oid,
      sub: req.authUser.sub,
      upn: req.authUser.upn,
      name: req.authUser.name,
      tenantId: req.authUser.tenantId,
      roles: req.authUser.roles,
      scopes: req.authUser.scopes,
      appRole: req.authUser.appRole,
      roleLabel: req.authUser.roleLabel,
      permissions: req.authUser.permissions,
      permissionFlags: req.authUser.permissionFlags,
      isAdmin: req.authUser.isAdmin,
    },
    tokenValidation: {
      alg: req.authUser.tokenMeta.alg,
      kid: req.authUser.tokenMeta.kid,
      issuer: req.authUser.tokenMeta.issuer,
      audience: req.authUser.tokenMeta.audience,
      expiresAt: new Date(req.authUser.tokenMeta.expiresAt * 1000).toISOString(),
      jwksUri: req.authUser.tokenMeta.jwksUri,
    },
  });
};

/**
 * POST /api/auth/exchange-code
 * Intercambia el Authorization Code + PKCE recibido de Entra ID solicitando el scope
 * propio de nuestra API (`api://<CLIENT_ID>/access_as_user`), y verifica criptográficamente
 * el `access_token` resultante contra el JWKS (`?appid=<CLIENT_ID>`), `iss` v2.0 y `aud`.
 */
export const exchangeEntraAuthCode = async (req: Request, res: Response) => {
  try {
    const { code, codeVerifier, redirectUri, scope } = req.body as {
      code?: string;
      codeVerifier?: string;
      redirectUri?: string;
      scope?: string;
    };

    if (!code || typeof code !== 'string' || !code.trim()) {
      return res.status(400).json({
        status: 'error',
        code: 'MISSING_AUTH_CODE',
        message: 'El parámetro "code" es requerido para intercambiar el token.',
      });
    }

    const effectiveRedirectUri = (redirectUri || 'http://localhost:3000').trim();
    if (!isSafeRedirectUri(effectiveRedirectUri)) {
      return res.status(400).json({
        status: 'error',
        code: 'INVALID_REDIRECT_URI',
        message: 'El parámetro "redirectUri" no tiene un formato URL válido.',
      });
    }

    const tenantId = process.env.TENANT_ID?.trim() || '';
    const clientId = process.env.CLIENT_ID?.trim() || '';
    const clientSecret = process.env.CLIENT_SECRET?.trim() || '';

    const defaultApiScope =
      process.env.AZURE_API_SCOPE?.trim() ||
      `openid profile email api://${clientId}/access_as_user`;

    const effectiveScope =
      typeof scope === 'string' && scope.trim().length > 0 && scope.length <= 250
        ? scope.trim()
        : defaultApiScope;

    const tokenEndpoint = `https://login.microsoftonline.com/${encodeURIComponent(
      tenantId
    )}/oauth2/v2.0/token`;

    const bodyParams = new URLSearchParams({
      client_id: clientId,
      scope: effectiveScope,
      grant_type: 'authorization_code',
      code: code.trim(),
      redirect_uri: effectiveRedirectUri,
    });

    if (codeVerifier && typeof codeVerifier === 'string' && codeVerifier.trim()) {
      bodyParams.append('code_verifier', codeVerifier.trim());
    }
    // En Entra ID con cliente público / SPA + PKCE (AADSTS700025), no se debe adjuntar client_secret
    // en el grant authorization_code (CLIENT_SECRET se reserva para ClientSecretCredential de Graph API).
    if (process.env.AZURE_AUTH_CODE_USE_SECRET === 'true' && clientSecret) {
      bodyParams.append('client_secret', clientSecret);
    }

    const requestOrigin = new URL(effectiveRedirectUri).origin;

    const tokenRes = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Origin: requestOrigin,
      },
      body: bodyParams.toString(),
      signal: AbortSignal.timeout(8000),
    });

    const tokenData = (await tokenRes.json()) as Record<string, unknown>;

    if (!tokenRes.ok) {
      console.warn('⚠️ Error en token endpoint de Microsoft Entra ID:', tokenData);
      return res.status(tokenRes.status).json({
        status: 'error',
        code: 'ENTRA_TOKEN_EXCHANGE_FAILED',
        message:
          typeof tokenData.error_description === 'string'
            ? tokenData.error_description
            : typeof tokenData.error === 'string'
            ? tokenData.error
            : 'Error intercambiando el código de autorización con Entra ID',
        details: tokenData,
      });
    }

    const accessToken =
      typeof tokenData.access_token === 'string' ? tokenData.access_token.trim() : '';
    const idToken =
      typeof tokenData.id_token === 'string' ? tokenData.id_token.trim() : '';

    if (!accessToken && !idToken) {
      return res.status(502).json({
        status: 'error',
        code: 'MISSING_TOKENS',
        message: 'Microsoft Entra ID no retornó access_token ni id_token.',
      });
    }

    const verifier = getDefaultEntraJwksVerifier();

    // Prioridad 1: Verificar el `access_token` propio emitido para nuestra API (`api://<CLIENT_ID>/access_as_user`)
    let verifiedJwt = '';
    let tokenKind: 'access_token' | 'id_token' = 'access_token';
    let verificationResult: Awaited<ReturnType<typeof verifier.verifyJwt>> | null = null;

    if (accessToken) {
      try {
        verificationResult = await verifier.verifyJwt(accessToken);
        verifiedJwt = accessToken;
        tokenKind = 'access_token';
      } catch (accessErr) {
        // Si el usuario aún no expuso api://<CLIENT_ID>/access_as_user y solicitó solo openid profile email,
        // el access_token es de Graph y respaldamos con el id_token verificable por JWKS.
        if (!idToken) {
          throw accessErr;
        }
      }
    }

    if (!verificationResult && idToken) {
      verificationResult = await verifier.verifyJwt(idToken);
      verifiedJwt = idToken;
      tokenKind = 'id_token';
    }

    if (!verificationResult || !verifiedJwt) {
      return res.status(401).json({
        status: 'error',
        code: 'UNVERIFIABLE_TOKEN',
        message: 'Ninguno de los tokens emitidos superó la verificación JWKS.',
      });
    }

    const { payload, metadata } = verificationResult;
    const verifiedUser = buildAuthenticatedUserFromVerifiedToken(payload, metadata);

    return res.status(200).json({
      status: 'success',
      jwt: verifiedJwt,
      tokenKind,
      accessToken: tokenKind === 'access_token' ? accessToken : undefined,
      idToken: idToken || undefined,
      tokenType: tokenData.token_type || 'Bearer',
      expiresIn: tokenData.expires_in,
      user: {
        oid: verifiedUser.oid,
        upn: verifiedUser.upn,
        name: verifiedUser.name,
        tenantId: verifiedUser.tenantId,
        roles: verifiedUser.roles,
        scopes: verifiedUser.scopes,
        appRole: verifiedUser.appRole,
        roleLabel: verifiedUser.roleLabel,
        permissions: verifiedUser.permissions,
        permissionFlags: verifiedUser.permissionFlags,
      },
      tokenValidation: {
        alg: metadata.alg,
        kid: metadata.kid,
        issuer: metadata.issuer,
        audience: metadata.audience,
        expiresAt: new Date(metadata.expiresAt * 1000).toISOString(),
      },
    });
  } catch (error: unknown) {
    const errMsg = error instanceof Error ? error.message : 'Error desconocido';
    console.error('❌ Error en exchangeEntraAuthCode:', errMsg);
    return res.status(500).json({
      status: 'error',
      message: 'Fallo interno al procesar o verificar el intercambio de código con Microsoft Entra ID.',
      technical_reason: errMsg,
    });
  }
};

let lastPersistedScanAtMs = 0;
const MIN_AUTO_PERSIST_INTERVAL_MS = 15_000;

/**
 * GET /api/security/scan
 * 1. Escanea identidades y métodos MFA reales en Microsoft Graph API.
 * 2. Cruza con remediaciones previas registradas en PostgreSQL (`app_audit_logs`).
 * 3. Guarda corte en `sec_score_hist` y devuelve identidades, KPIs, bitácora e histórico.
 */
export const scanTenantAndPersist = async (req: Request, res: Response) => {
  try {
    const actorUpn = req.authUser?.upn || 'usuario@entraid.local';
    const actorName = req.authUser?.name || actorUpn;
    const actorAppRole = req.authUser?.appRole || 'Auditor_Lectura';
    const forceRefresh =
      req.query.refresh === 'true' || req.query.force === 'true';

    const scanResult = await EntraGraphService.scanTenantDirectory({
      forceRefresh,
    });

    // 1. Consultar remediaciones exitosas en PostgreSQL con su timestamp para reconciliación inteligente
    const remediatedByTarget = new Map<
      string,
      Array<{ action: string; createdAtMs: number }>
    >();
    try {
      const remLogs = await pool.query(
        `SELECT LOWER(tgt_usr) AS target_key, act_code, created_at, details
         FROM app_audit_logs
         WHERE act_code IN ('ENFORCE_MFA', 'REVOKE_SESSION', 'DISABLE_ACCOUNT')
         ORDER BY created_at DESC`
      );
      for (const row of remLogs.rows) {
        const key = String(row.target_key || '').trim();
        if (!key) continue;
        // Ignorar intentos de remediación que hayan fallado en Graph API
        if (row.details && row.details.executedInGraph === false) {
          continue;
        }
        if (!remediatedByTarget.has(key)) {
          remediatedByTarget.set(key, []);
        }
        remediatedByTarget.get(key)!.push({
          action: String(row.act_code),
          createdAtMs: row.created_at ? new Date(row.created_at).getTime() : Date.now(),
        });
      }
    } catch (remErr) {
      console.warn('⚠️ Aviso al consultar remediaciones previas en PostgreSQL:', remErr);
    }

    const nowMs = Date.now();
    const EVENTUAL_CONSISTENCY_WINDOW_MS = 10 * 60 * 1000; // 10 minutos

    // 2. Reconciliar identidades escaneadas con telemetría real de Graph API y bitácora PostgreSQL
    const reconciledIdentities = scanResult.identities.map((identity) => {
      const historyForUser =
        remediatedByTarget.get(identity.email.toLowerCase()) ||
        remediatedByTarget.get(identity.id.toLowerCase());

      if (!historyForUser || historyForUser.length === 0) {
        return identity;
      }

      const actionsApplied = new Set<string>();
      for (const entry of historyForUser) {
        if (entry.action === 'DISABLE_ACCOUNT') {
          // Si en Graph API la cuenta aparece habilitada (accountEnabled: true) y el log de bloqueo tiene >10 min,
          // significa que fue rehabilitada en Azure Portal -> prevalece el estado vivo de Graph API.
          const isCurrentlyDisabledInGraph =
            identity.telemetryMeta?.accountEnabled === false;
          const isWithinConsistencyWindow =
            nowMs - entry.createdAtMs <= EVENTUAL_CONSISTENCY_WINDOW_MS;
          if (isCurrentlyDisabledInGraph || isWithinConsistencyWindow) {
            actionsApplied.add('DISABLE_ACCOUNT');
          }
        } else {
          actionsApplied.add(entry.action);
        }
      }

      if (actionsApplied.size === 0) {
        return identity;
      }

      const mfaEnforcedInDb = actionsApplied.has('ENFORCE_MFA');
      const actionMatched =
        actionsApplied.has(identity.actionCode) ||
        actionsApplied.has('DISABLE_ACCOUNT') ||
        mfaEnforcedInDb;

      const isNowRemediated = identity.remediated || actionMatched;

      return {
        ...identity,
        remediated: isNowRemediated,
        mfaStatus: mfaEnforcedInDb ? ('Configurado' as const) : identity.mfaStatus,
        riskScore: isNowRemediated ? Math.min(identity.riskScore, 18) : identity.riskScore,
        riskLabel: isNowRemediated ? ('BAJO' as const) : identity.riskLabel,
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

    // 4. Guardar corte histórico en sec_score_hist y evento en app_audit_logs
    // (evita duplicados por montajes concurrentes de React StrictMode a menos que sea refresh explícito)
    const shouldPersistNewCut =
      forceRefresh ||
      Date.now() - lastPersistedScanAtMs >= MIN_AUTO_PERSIST_INTERVAL_MS;

    let insertedAuditLog = null;
    if (shouldPersistNewCut) {
      lastPersistedScanAtMs = Date.now();
      try {
        await pool.query(
          `INSERT INTO sec_score_hist (no_mfa_cnt, total_usrs) VALUES ($1, $2)`,
          [sinMfaPending, scanResult.totalIdentities]
        );
      } catch (dbErr) {
        console.warn('⚠️ Error al insertar en sec_score_hist:', dbErr);
      }

      // 5. Registrar evento de escaneo en app_audit_logs con el Rol de Aplicación real del JWT
      try {
        const auditDetails = {
          httpStatus: 'Completado',
          graphEndpoint: 'GET /users + /$batch authentication/methods (Graph API)',
          adminName: actorName,
          totalScanned: scanResult.totalIdentities,
        };

        const insertRes = await pool.query(
          `INSERT INTO app_audit_logs (adm_usr, usr_role, act_code, tgt_usr, details)
           VALUES ($1, $2, $3, $4, $5)
           RETURNING id, adm_usr, usr_role, act_code, tgt_usr, details, created_at`,
          [
            actorUpn,
            actorAppRole,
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
            adm_name: actorName,
            usr_role: actorAppRole,
            act_code: 'TENANT_SCAN',
            actionLabel: ACTION_LABELS.TENANT_SCAN,
            tgt_usr: row.tgt_usr,
            details: row.details,
          };
        }
      } catch (dbErr) {
        console.warn('⚠️ Error al insertar escaneo en app_audit_logs:', dbErr);
      }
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
 * contra Microsoft Graph API, guarda la trazabilidad en `app_audit_logs` con el rol real del JWT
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

    const actorOid = (req.authUser?.oid || '').trim().toLowerCase();
    const actorUpn = req.authUser?.upn || 'admin@entraid.local';
    const actorName = req.authUser?.name || actorUpn;
    const actorAppRole = req.authUser?.appRole || 'Administrador_Remediacion';

    // Prevención de Auto-Bloqueo (Self-Lockout Guard): Impide que el administrador deshabilite su propia cuenta en sesión
    if (
      actionCode === 'DISABLE_ACCOUNT' &&
      ((actorOid &&
        (targetIdentifier.toLowerCase() === actorOid ||
          (targetUserId || '').trim().toLowerCase() === actorOid)) ||
        targetIdentifier.toLowerCase() === actorUpn.toLowerCase() ||
        targetUpnDisplay.toLowerCase() === actorUpn.toLowerCase())
    ) {
      return res.status(409).json({
        status: 'error',
        code: 'SELF_LOCKOUT_PREVENTED',
        message:
          'Operación bloqueada por seguridad: No puede deshabilitar (DISABLE_ACCOUNT) su propia cuenta administrativa actualmente en sesión.',
      });
    }

    // 1. Ejecutar acción en Microsoft Graph API
    const graphOutcome = await EntraGraphService.executeRemediation(
      targetIdentifier,
      actionCode
    );

    // 2. Registrar trazabilidad en PostgreSQL (app_audit_logs) con el Rol de Aplicación real
    const detailsPayload = {
      ip: ip || req.ip || 'Graph API Direct',
      httpStatus: graphOutcome.httpStatus,
      graphEndpoint: graphOutcome.graphEndpoint,
      executedInGraph: graphOutcome.executedInGraph,
      detailMessage: graphOutcome.detailMessage,
      adminName: actorName,
    };

    const insertRes = await pool.query(
      `INSERT INTO app_audit_logs (adm_usr, usr_role, act_code, tgt_usr, details)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, adm_usr, usr_role, act_code, tgt_usr, details, created_at`,
      [
        actorUpn,
        actorAppRole,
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
      adm_name: actorName,
      usr_role: actorAppRole,
      act_code: row.act_code,
      actionLabel: ACTION_LABELS[actionCode] || actionCode,
      tgt_usr: row.tgt_usr,
      details: row.details,
    };

    // 3. Si la remediación falló en Microsoft Graph API, retornamos error 502 manteniendo el log de auditoría
    if (!graphOutcome.executedInGraph) {
      return res.status(502).json({
        status: 'error',
        code: 'GRAPH_REMEDIATION_FAILED',
        message: `Microsoft Graph API rechazó la acción ${actionCode} sobre ${targetUpnDisplay}: ${graphOutcome.detailMessage}`,
        executedInGraph: false,
        auditLog: auditLogEntry,
      });
    }

    // 4. Si la remediación exitosa reduce usuarios sin MFA (ENFORCE_MFA o DISABLE_ACCOUNT), actualizar sec_score_hist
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
