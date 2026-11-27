import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import dotenv from 'dotenv';
import type { Request, Response, NextFunction } from 'express';
import {
  buildAuthenticatedUserFromVerifiedToken,
  createAuthenticationMiddleware,
} from '../middlewares/authenticationMiddleware';
import {
  authorizeRoles,
  requireAnyAppRole,
} from '../middlewares/authorizationMiddleware';
import { EntraJwksVerifier, JwtVerificationError } from '../services/entraJwksVerifier';

dotenv.config();
dotenv.config({ path: path.resolve(process.cwd(), '../.env') });

function generatePkce(): { verifier: string; challenge: string; state: string } {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(20).toString('base64url');
  return { verifier, challenge, state };
}

async function simulateRouteCheck(
  middlewares: Array<(req: Request, res: Response, next: NextFunction) => unknown>,
  jwt: string
): Promise<{ allowed: boolean; statusCode: number; code: string }> {
  const req = {
    headers: { authorization: `Bearer ${jwt}` },
  } as unknown as Request;

  let statusCode = 200;
  let errorCode = 'OK';
  let responded = false;

  const res = {
    status(code: number) {
      statusCode = code;
      return this;
    },
    json(body: Record<string, unknown>) {
      errorCode = String(body.code || 'DENIED');
      responded = true;
      return this;
    },
  } as unknown as Response;

  let reachedEnd = false;
  const step = async (idx: number): Promise<void> => {
    if (responded) return;
    if (idx >= middlewares.length) {
      reachedEnd = true;
      return;
    }
    let nextCalled = false;
    await middlewares[idx](req, res, () => {
      nextCalled = true;
    });
    if (nextCalled && !responded) {
      await step(idx + 1);
    }
  };

  await step(0);
  return {
    allowed: reachedEnd && statusCode === 200,
    statusCode: reachedEnd ? 200 : statusCode,
    code: reachedEnd ? 'AUTHORIZED' : errorCode,
  };
}

async function inspectAndVerifyRealJwt(verifier: EntraJwksVerifier, rawJwt: string) {
  const cleanJwt = rawJwt.trim().replace(/^Bearer\s+/i, '');
  console.log('\n====================================================================');
  console.log('🔎 VERIFICANDO FIRMA JWKS (RS256), AUDIENCE, ISSUER Y APP ROLES...');
  console.log('====================================================================');

  const { header, payload, metadata } = await verifier.verifyJwt(cleanJwt);
  const authUser = buildAuthenticatedUserFromVerifiedToken(payload, metadata);

  console.log('✅ 1. FIRMA CRIPTOGRÁFICA Y METADATOS OIDC VERIFICADOS:');
  console.log(`   • Algoritmo JWS       : ${metadata.alg} (typ: ${header.typ || 'JWT'})`);
  console.log(`   • Key ID (kid JWKS)   : ${metadata.kid}`);
  console.log(`   • Emisor (iss)        : ${metadata.issuer}`);
  console.log(`   • Receptor (aud)      : ${metadata.audience}`);
  console.log(`   • Tenant ID (tid)     : ${metadata.tenantId}`);
  console.log(
    `   • Expira en           : ${new Date(metadata.expiresAt * 1000).toISOString()}`
  );

  console.log('\n👤 2. IDENTIDAD Y ROLES DE APLICACIÓN EXTRAÍDOS DEL JWT:');
  console.log(`   • Usuario (UPN)       : ${authUser.upn}`);
  console.log(`   • Nombre              : ${authUser.name}`);
  console.log(`   • Object ID (oid)     : ${authUser.oid}`);
  console.log(
    `   • Scopes API (scp)    : [${authUser.scopes.join(', ') || 'ninguno (id_token)'}]`
  );
  console.log(
    `   • Claim roles crudo   : [${authUser.roles.join(', ') || 'SIN ROLES EN JWT'}]`
  );
  console.log(
    `   • App Role Resuelto   : ${authUser.appRole ?? '❌ NINGUNO (Acceso será 403)'} (${authUser.roleLabel})`
  );
  console.log(`   • Permisos Efectivos  : [${authUser.permissions.join(', ')}]`);

  const authenticate = createAuthenticationMiddleware(verifier);

  const routesToTest = [
    {
      endpoint: 'GET  /api/auth/me',
      guards: [authenticate, requireAnyAppRole],
    },
    {
      endpoint: 'GET  /api/security/scan',
      guards: [
        authenticate,
        authorizeRoles(
          'Auditor_Lectura',
          'Administrador_Remediacion',
          'Administrador_Global'
        ),
      ],
    },
    {
      endpoint: 'GET  /api/security/audit-logs',
      guards: [
        authenticate,
        authorizeRoles(
          'Auditor_Lectura',
          'Administrador_Remediacion',
          'Administrador_Global'
        ),
      ],
    },
    {
      endpoint: 'POST /api/security/remediate',
      guards: [
        authenticate,
        authorizeRoles('Administrador_Remediacion', 'Administrador_Global'),
      ],
    },
    {
      endpoint: 'GET  /api/tenant/test-connection (Módulos)',
      guards: [authenticate, authorizeRoles('Administrador_Global')],
    },
  ];

  console.log('\n🛡️  3. SIMULACIÓN EN VIVO CONTRA MIDDLEWARES DE AUTENTICACIÓN + AUTORIZACIÓN:');
  const routeResults: Array<{
    endpoint: string;
    allowed: boolean;
    statusCode: number;
    code: string;
  }> = [];

  for (const r of routesToTest) {
    const result = await simulateRouteCheck(r.guards, cleanJwt);
    routeResults.push({ endpoint: r.endpoint, ...result });
    const badge = result.allowed
      ? `✅ HTTP ${result.statusCode} PERMITIDO`
      : `⛔ HTTP ${result.statusCode} BLOQUEADO (${result.code})`;
    console.log(`   • ${r.endpoint.padEnd(44)} -> ${badge}`);
  }
  console.log('====================================================================\n');

  return { authUser, metadata, routeResults };
}

async function runLiveJwksProbe(verifier: EntraJwksVerifier) {
  console.log('\n🌐 Consultando OpenID Discovery y llaves públicas JWKS en Microsoft Entra ID...');
  const probe = await verifier.probeLiveJwksEndpoint();
  console.log('✅ Conexión JWKS exitosa con Microsoft Entra ID:');
  console.log(`   • Tenant ID           : ${probe.tenantId}`);
  console.log(`   • Client ID           : ${probe.clientId}`);
  console.log(`   • Emisor esperado     : ${probe.expectedIssuer}`);
  console.log(`   • Audiencias válidas  : ${probe.expectedAudiences.join(' | ')}`);
  console.log(`   • JWKS URI (?appid)   : ${probe.jwksUri}`);
  console.log(`   • Claves RSA activas  : ${probe.keysLoadedCount} -> [${probe.activeKeyIds.join(', ')}]`);
  console.log(`   • Sincronizado en     : ${probe.fetchedAt}\n`);
}

async function runInteractiveOAuthLoginTest(verifier: EntraJwksVerifier) {
  const summary = verifier.getPublicConfigSummary();
  const clientSecret = process.env.CLIENT_SECRET?.trim() || '';
  const redirectUri = 'http://localhost:3000';
  const requestedScope = `openid profile email api://${summary.clientId}/access_as_user`;

  // Mapa de states activos -> codeVerifier para permitir probar múltiples usuarios seguidos
  const pendingPkceByState = new Map<string, string>();

  function createLoginAuthorizeUrl(): string {
    const { verifier: codeVerifier, challenge, state } = generatePkce();
    pendingPkceByState.set(state, codeVerifier);

    const authParams = new URLSearchParams({
      client_id: summary.clientId,
      response_type: 'code',
      redirect_uri: redirectUri,
      response_mode: 'query',
      scope: requestedScope,
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    });

    return `https://login.microsoftonline.com/${encodeURIComponent(
      summary.tenantId
    )}/oauth2/v2.0/authorize?${authParams.toString()}`;
  }

  await new Promise<void>((_resolve, reject) => {
    const server = http.createServer(async (req, res) => {
      try {
        const reqUrl = new URL(req.url || '/', redirectUri);

        if (reqUrl.pathname === '/login') {
          const targetAuthUrl = createLoginAuthorizeUrl();
          res.writeHead(302, { Location: targetAuthUrl });
          res.end();
          return;
        }

        const code = reqUrl.searchParams.get('code');
        const returnedState = reqUrl.searchParams.get('state');
        const err = reqUrl.searchParams.get('error');

        if (!code && !err) {
          const freshUrl = createLoginAuthorizeUrl();
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>Probador JWKS & App Roles - Entra ID</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f19;color:#e2e8f0;padding:3rem;max-width:760px;margin:0 auto}
.card{background:#1e2433;border:1px solid #334155;border-radius:14px;padding:2rem}
a.btn{display:inline-block;background:#0284c7;color:#fff;text-decoration:none;padding:0.85rem 1.5rem;border-radius:10px;font-weight:700;margin-top:1rem}
a.btn:hover{background:#0369a1}code{background:#0f172a;padding:2px 6px;border-radius:4px;color:#38bdf8}</style></head>
<body>
  <div class="card">
    <h2>🔐 Probador E2E de Llaves JWKS (RS256), Emisor, Receptor y App Roles</h2>
    <p>Haz clic abajo para autenticarte en Microsoft Entra ID con cualquiera de tus usuarios del Tenant (<code>Auditor_Lectura</code>, <code>Administrador_Remediacion</code> o <code>Administrador_Global</code>).</p>
    <p><b>Scope solicitado:</b> <code>${requestedScope}</code></p>
    <a class="btn" href="${freshUrl}">Iniciar sesión con Microsoft Entra ID &rarr;</a>
  </div>
</body></html>`);
          return;
        }

        if (err) {
          const desc = reqUrl.searchParams.get('error_description') || err;
          console.error(`\n❌ Entra ID devolvió error OAuth: ${err}\n   ${desc}`);
          res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(`<!doctype html><html lang="es"><body style="font-family:system-ui;background:#0b0f19;color:#f87171;padding:2rem">
            <h2>❌ Error desde Entra ID: ${err}</h2><pre style="white-space:pre-wrap;color:#e2e8f0">${desc}</pre>
            <p><a href="/login" style="color:#38bdf8">Reintentar con otro usuario</a></p></body></html>`);
          return;
        }

        const codeVerifier = returnedState ? pendingPkceByState.get(returnedState) : undefined;
        if (!returnedState || !codeVerifier) {
          throw new Error(
            'El parámetro state no coincide o ya fue utilizado (protección anti-CSRF activada).'
          );
        }
        pendingPkceByState.delete(returnedState);

        const tokenEndpoint = `https://login.microsoftonline.com/${encodeURIComponent(
          summary.tenantId
        )}/oauth2/v2.0/token`;

        const body = new URLSearchParams({
          client_id: summary.clientId,
          scope: requestedScope,
          grant_type: 'authorization_code',
          code: code!,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
        });
        if (process.env.AZURE_AUTH_CODE_USE_SECRET === 'true' && clientSecret) {
          body.append('client_secret', clientSecret);
        }

        const tokenRes = await fetch(tokenEndpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
            Origin: redirectUri,
          },
          body: body.toString(),
        });

        const tokenJson = (await tokenRes.json()) as Record<string, unknown>;
        if (!tokenRes.ok) {
          console.error('\n❌ Falló el intercambio de token en Entra ID:', tokenJson);
          res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(`<h2>Fallo intercambiando código</h2><pre>${JSON.stringify(tokenJson, null, 2)}</pre><p><a href="/login">Reintentar</a></p>`);
          return;
        }

        const accessToken = String(tokenJson.access_token || '');
        const idToken = String(tokenJson.id_token || '');
        const targetJwt = accessToken || idToken;
        const tokenKindLabel = accessToken ? 'access_token (API Propia)' : 'id_token (OIDC)';

        console.log(`\n🎟️  Token recibido desde Entra ID: ${tokenKindLabel}`);

        const { authUser, metadata, routeResults } = await inspectAndVerifyRealJwt(
          verifier,
          targetJwt
        );

        const rowsHtml = routeResults
          .map(
            (r) =>
              `<tr><td style="padding:8px;border-bottom:1px solid #334155;font-family:monospace">${r.endpoint}</td>
               <td style="padding:8px;border-bottom:1px solid #334155;font-weight:700;color:${
                 r.allowed ? '#34d399' : '#f87171'
               }">${r.allowed ? `✓ HTTP 200 PERMITIDO` : `✗ HTTP ${r.statusCode} BLOQUEADO (${r.code})`}</td></tr>`
          )
          .join('');

        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>JWT Verificado - Entra ID</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f19;color:#e2e8f0;padding:2rem;max-width:900px;margin:0 auto}
.card{background:#1e2433;border:1px solid #334155;border-radius:12px;padding:1.5rem;margin-bottom:1rem}
textarea{width:100%;height:120px;background:#0f172a;color:#38bdf8;border:1px solid #334155;border-radius:8px;padding:0.75rem;font-family:monospace;font-size:12px}
.ok{color:#34d399;font-weight:700}a.btn{display:inline-block;background:#0284c7;color:#fff;text-decoration:none;padding:0.7rem 1.25rem;border-radius:8px;font-weight:700}</style></head>
<body>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap">
      <h2 class="ok" style="margin:0">✓ Firma JWKS (RS256), Emisor (iss) y Receptor (aud) Verificados</h2>
      <a class="btn" href="/login">Probar otro usuario del Tenant &rarr;</a>
    </div>
    <p><b>Tipo de Token:</b> ${tokenKindLabel}</p>
    <p><b>Usuario:</b> ${authUser.name} (<code>${authUser.upn}</code>)</p>
    <p><b>App Role Resuelto:</b> <b style="color:#38bdf8">${authUser.appRole ?? 'SIN ROL ASIGNADO'}</b> (${authUser.roleLabel}) | <b>Claim roles:</b> <code>[${authUser.roles.join(', ')}]</code></p>
    <p><b>Scopes (scp):</b> <code>[${authUser.scopes.join(', ')}]</code></p>
    <p><b>Issuer (iss):</b> <code>${metadata.issuer}</code></p>
    <p><b>Audience (aud):</b> <code>${metadata.audience}</code> | <b>Key ID (kid):</b> <code>${metadata.kid}</code></p>
  </div>
  <div class="card">
    <h3 style="margin-top:0">🛡️ Resultado en Middlewares (Autenticación + Autorización RBAC)</h3>
    <table style="width:100%;border-collapse:collapse;font-size:14px">${rowsHtml}</table>
  </div>
  <div class="card">
    <p style="margin-top:0"><b>Bearer JWT emitido y verificado:</b></p>
    <textarea readonly>${targetJwt}</textarea>
  </div>
</body></html>`);
      } catch (cbErr) {
        const msg = cbErr instanceof Error ? cbErr.message : String(cbErr);
        console.error('\n❌ Error durante la verificación del token:', msg);
        res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html><html lang="es"><body style="font-family:system-ui;background:#0b0f19;color:#f87171;padding:2rem">
          <h2>❌ Rechazo en Verificación Criptográfica JWT</h2><pre style="white-space:pre-wrap;color:#e2e8f0">${msg}</pre>
          <p><a href="/login" style="color:#38bdf8">Probar nuevamente</a></p></body></html>`);
      }
    });

    server.on('error', (err) => {
      reject(
        new Error(
          `No se pudo abrir http://localhost:3000 (verifique que el puerto 3000 esté libre). Detalle: ${err.message}`
        )
      );
    });

    server.listen(3000, () => {
      const initialAuthUrl = createLoginAuthorizeUrl();
      console.log('\n🚀 Servidor interactivo de verificación OAuth PKCE + JWKS activo en:');
      console.log('   👉 http://localhost:3000');
      console.log('\n🔗 O entra directamente al login de Microsoft Entra ID con esta URL:');
      console.log(`   ${initialAuthUrl}`);
      console.log('\n⏳ Esperando que inicies sesión con tus usuarios del Tenant...');
    });
  });
}

async function main() {
  const args = process.argv.slice(2);
  const verifier = new EntraJwksVerifier();

  await runLiveJwksProbe(verifier);

  const tokenFlagIdx = args.indexOf('--token');
  if (tokenFlagIdx !== -1 && args[tokenFlagIdx + 1]) {
    await inspectAndVerifyRealJwt(verifier, args[tokenFlagIdx + 1]);
    return;
  }

  if (args.includes('--login')) {
    await runInteractiveOAuthLoginTest(verifier);
    return;
  }

  const positionalJwt = args.find((a) => a.startsWith('eyJ'));
  if (positionalJwt) {
    await inspectAndVerifyRealJwt(verifier, positionalJwt);
  }
}

main().catch((err) => {
  if (err instanceof JwtVerificationError) {
    console.error(`\n❌ RECHAZO DE SEGURIDAD JWT [${err.code}]: ${err.message}`);
    if (err.details) {
      console.error('   Detalles:', JSON.stringify(err.details, null, 2));
    }
  } else {
    console.error('\n❌ Error en verificación en vivo:', err instanceof Error ? err.message : err);
  }
  process.exit(1);
});
