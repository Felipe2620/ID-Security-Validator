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
  for (const r of routesToTest) {
    const result = await simulateRouteCheck(r.guards, cleanJwt);
    const badge = result.allowed
      ? `✅ HTTP ${result.statusCode} PERMITIDO`
      : `⛔ HTTP ${result.statusCode} BLOQUEADO (${result.code})`;
    console.log(`   • ${r.endpoint.padEnd(44)} -> ${badge}`);
  }
  console.log('====================================================================\n');

  return { authUser, metadata };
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

  const { verifier: codeVerifier, challenge, state } = generatePkce();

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

  const authorizeUrl = `https://login.microsoftonline.com/${encodeURIComponent(
    summary.tenantId
  )}/oauth2/v2.0/authorize?${authParams.toString()}`;

  await new Promise<void>((resolve, reject) => {
    const server = http.createServer(async (req, res) => {
      try {
        const reqUrl = new URL(req.url || '/', redirectUri);
        const code = reqUrl.searchParams.get('code');
        const returnedState = reqUrl.searchParams.get('state');
        const err = reqUrl.searchParams.get('error');

        if (!code && !err) {
          res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end('Esperando retorno OAuth 2.0 desde Microsoft Entra ID...');
          return;
        }

        if (err) {
          const desc = reqUrl.searchParams.get('error_description') || err;
          console.error(`\n❌ Entra ID devolvió error OAuth: ${err}\n   ${desc}`);
          res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(`<h2>Error desde Entra ID: ${err}</h2><pre>${desc}</pre>`);
          server.close(() => resolve());
          return;
        }

        if (returnedState !== state) {
          throw new Error('El parámetro state no coincide (protección anti-CSRF activada).');
        }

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
        if (clientSecret) {
          body.append('client_secret', clientSecret);
        }

        const tokenRes = await fetch(tokenEndpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: body.toString(),
        });

        const tokenJson = (await tokenRes.json()) as Record<string, unknown>;
        if (!tokenRes.ok) {
          console.error('\n❌ Falló el intercambio de token en Entra ID:', tokenJson);
          res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(`<h2>Fallo intercambiando código</h2><pre>${JSON.stringify(tokenJson, null, 2)}</pre>`);
          server.close(() => resolve());
          return;
        }

        const accessToken = String(tokenJson.access_token || '');
        const idToken = String(tokenJson.id_token || '');
        const targetJwt = accessToken || idToken;

        console.log(
          `\n🎟️  Token recibido desde Entra ID (${accessToken ? 'access_token de API' : 'id_token'})`
        );

        const { authUser, metadata } = await inspectAndVerifyRealJwt(verifier, targetJwt);

        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html lang="es"><head><meta charset="utf-8"><title>JWT Verificado - Entra ID</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f19;color:#e2e8f0;padding:2rem;max-width:860px;margin:0 auto}
.card{background:#1e2433;border:1px solid #334155;border-radius:12px;padding:1.5rem;margin-bottom:1rem}
textarea{width:100%;height:130px;background:#0f172a;color:#38bdf8;border:1px solid #334155;border-radius:8px;padding:0.75rem;font-family:monospace;font-size:12px}
.ok{color:#34d399;font-weight:700}</style></head>
<body>
  <div class="card">
    <h2 class="ok">✓ JWT de Microsoft Entra ID Verificado por JWKS (RS256)</h2>
    <p><b>Usuario:</b> ${authUser.name} (${authUser.upn})</p>
    <p><b>App Role en Tenant:</b> ${authUser.appRole ?? 'SIN ROL ASIGNADO'} | <b>Claim roles:</b> [${authUser.roles.join(', ')}]</p>
    <p><b>Scopes (scp):</b> [${authUser.scopes.join(', ')}]</p>
    <p><b>Issuer (iss):</b> ${metadata.issuer}</p>
    <p><b>Audience (aud):</b> ${metadata.audience} | <b>kid:</b> ${metadata.kid}</p>
  </div>
  <div class="card">
    <p><b>Bearer Access Token emitido (listo para copiar si deseas probar en UI/Postman):</b></p>
    <textarea readonly>${targetJwt}</textarea>
  </div>
</body></html>`);

        server.close(() => resolve());
      } catch (cbErr) {
        const msg = cbErr instanceof Error ? cbErr.message : String(cbErr);
        console.error('\n❌ Error durante la verificación del token:', msg);
        res.writeHead(401, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(`Error de verificación JWT: ${msg}`);
        server.close(() => resolve());
      }
    });

    server.on('error', (err) => {
      reject(
        new Error(
          `No se pudo abrir http://localhost:3000 para recibir el callback OAuth (¿está corriendo el FrontEnd en el puerto 3000? Si es así, prueba directamente desde http://localhost:3000 o pásale el JWT con --token). Detalle: ${err.message}`
        )
      );
    });

    server.listen(3000, () => {
      console.log('\n🚀 Servidor temporal de prueba OAuth PKCE escuchando en http://localhost:3000');
      console.log('👉 Abre esta URL en tu navegador e inicia sesión con cualquiera de tus usuarios del Tenant:\n');
      console.log(authorizeUrl);
      console.log('\n⏳ Esperando inicio de sesión en Microsoft Entra ID (Ctrl+C para cancelar)...');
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

  // Si se pasó un JWT directo como primer argumento posicional (ej. npm run verify:jwt -- eyJ...)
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
