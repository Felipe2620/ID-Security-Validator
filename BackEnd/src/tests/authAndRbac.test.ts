import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import { EntraJwksVerifier } from '../services/entraJwksVerifier';
import { createAuthenticationMiddleware } from '../middlewares/authenticationMiddleware';
import {
  authorizePermissions,
  authorizeRoles,
  requireAnyAppRole,
} from '../middlewares/authorizationMiddleware';
import {
  applySecurityHeaders,
  createSlidingWindowRateLimiter,
  enforceCsrfAndJsonHeaders,
} from '../middlewares/securityHardeningMiddleware';
import { calculateIdentityRiskProfile } from '../services/entraGraphService';

const TEST_TENANT_ID = '4c87468f-a072-4e8e-a8ad-f04e3884f1cd';
const TEST_CLIENT_ID = '81ebbc47-1df7-47b4-9368-21d7e8626dd7';
const TEST_ISSUER = `https://login.microsoftonline.com/${TEST_TENANT_ID}/v2.0`;
const TEST_JWKS_URI = `https://login.microsoftonline.com/${TEST_TENANT_ID}/discovery/v2.0/keys`;

// Generamos dos pares de claves RSA-2048 reales: una legítima del Tenant (kid-primary),
// una rotada (kid-rotated) y una de un atacante externo (attackerKey)
const primaryRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rotatedRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const attackerRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function exportPublicJwk(publicKey: crypto.KeyObject, kid: string) {
  const exported = publicKey.export({ format: 'jwk' }) as {
    kty: string;
    n: string;
    e: string;
  };
  return {
    kty: 'RSA',
    use: 'sig',
    kid,
    n: exported.n,
    e: exported.e,
    issuer: TEST_ISSUER,
  };
}

function signTestJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject
): string {
  const encHeader = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const encPayload = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = Buffer.from(`${encHeader}.${encPayload}`, 'utf8');
  const sig = crypto.sign('RSA-SHA256', signingInput, privateKey).toString('base64url');
  return `${encHeader}.${encPayload}.${sig}`;
}

function buildValidClaims(overrides: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    aud: TEST_CLIENT_ID,
    iss: TEST_ISSUER,
    tid: TEST_TENANT_ID,
    iat: now - 10,
    nbf: now - 10,
    exp: now + 3600,
    oid: '11111111-2222-3333-4444-555555555555',
    sub: 'subject-entra-user',
    preferred_username: 'seguridad@usc.edu.co',
    name: 'Analista Seguridad USC',
    roles: ['Administrador_Global'],
    ver: '2.0',
    ...overrides,
  };
}

interface MockHttpOutcome {
  statusCode: number;
  jsonBody: Record<string, unknown> | null;
  nextCalled: boolean;
  req: Request;
}

async function runMiddlewareChain(
  middlewares: Array<(req: Request, res: Response, next: NextFunction) => unknown>,
  authorizationHeader?: string
): Promise<MockHttpOutcome> {
  const req = {
    headers: authorizationHeader ? { authorization: authorizationHeader } : {},
  } as unknown as Request;

  let statusCode = 200;
  let jsonBody: Record<string, unknown> | null = null;
  let responded = false;

  const res = {
    status(code: number) {
      statusCode = code;
      return this;
    },
    json(body: Record<string, unknown>) {
      jsonBody = body;
      responded = true;
      return this;
    },
  } as unknown as Response;

  let index = 0;
  let reachedFinalNext = false;

  const invokeAt = async (idx: number): Promise<void> => {
    if (responded) return;
    if (idx >= middlewares.length) {
      reachedFinalNext = true;
      return;
    }
    let nextInvoked = false;
    await middlewares[idx](req, res, () => {
      nextInvoked = true;
    });
    if (nextInvoked && !responded) {
      await invokeAt(idx + 1);
    }
  };

  await invokeAt(index);

  return {
    statusCode,
    jsonBody,
    nextCalled: reachedFinalNext,
    req,
  };
}

test('Suite JWKS (RS256, iss, aud) + Separación Autenticación y Autorización RBAC', async (t) => {
  const originalFetch = globalThis.fetch;
  let activeJwksKeys = [exportPublicJwk(primaryRsa.publicKey, 'kid-primary-2026')];

  globalThis.fetch = (async (input: Parameters<typeof fetch>[0]) => {
    const urlStr = String(input);
    if (urlStr === TEST_JWKS_URI) {
      return new Response(JSON.stringify({ keys: activeJwksKeys }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response('Not Found', { status: 404 });
  }) as typeof fetch;

  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  const verifier = new EntraJwksVerifier({
    tenantId: TEST_TENANT_ID,
    clientId: TEST_CLIENT_ID,
    expectedIssuer: TEST_ISSUER,
    explicitJwksUri: TEST_JWKS_URI,
    jwksForceRefreshCooldownMs: 0,
  });

  const authenticate = createAuthenticationMiddleware(verifier);

  await t.test('1. Rechaza petición sin cabecera Authorization (401 MISSING_BEARER_TOKEN)', async () => {
    const res = await runMiddlewareChain([authenticate]);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'MISSING_BEARER_TOKEN');
    assert.equal(res.nextCalled, false);
  });

  await t.test('2. Rechaza ataques alg="none" o HS256 (401 UNSUPPORTED_ALGORITHM)', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify(buildValidClaims())).toString('base64url');
    const forged = `${header}.${payload}.fakesig`;

    const res = await runMiddlewareChain([authenticate], `Bearer ${forged}`);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'UNSUPPORTED_ALGORITHM');
  });

  await t.test('3. Rechaza access_token destinado a Microsoft Graph con nonce en cabecera', async () => {
    const graphToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026', nonce: 'ms-graph-nonce' },
      buildValidClaims({ aud: '00000003-0000-0000-c000-000000000000' }),
      primaryRsa.privateKey
    );

    const res = await runMiddlewareChain([authenticate], `Bearer ${graphToken}`);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'MICROSOFT_GRAPH_TOKEN_NOT_ACCEPTED');
  });

  await t.test('4. Rechaza firma adulterada o firmada con clave privada ajena al JWKS (401 INVALID_SIGNATURE)', async () => {
    const wrongKeyToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims(),
      attackerRsa.privateKey
    );

    const res = await runMiddlewareChain([authenticate], `Bearer ${wrongKeyToken}`);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'INVALID_SIGNATURE');
  });

  await t.test('5. Rechaza Emisor (iss) de otro Tenant (401 INVALID_ISSUER)', async () => {
    const badIssuerToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ iss: 'https://login.microsoftonline.com/otro-tenant-falso/v2.0' }),
      primaryRsa.privateKey
    );

    const res = await runMiddlewareChain([authenticate], `Bearer ${badIssuerToken}`);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'INVALID_ISSUER');
  });

  await t.test('6. Rechaza Receptor (aud) distinto a nuestro CLIENT_ID (401 INVALID_AUDIENCE)', async () => {
    const badAudienceToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ aud: '99999999-8888-7777-6666-555555555555' }),
      primaryRsa.privateKey
    );

    const res = await runMiddlewareChain([authenticate], `Bearer ${badAudienceToken}`);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'INVALID_AUDIENCE');
  });

  await t.test('7. Rechaza token expirado (401 TOKEN_EXPIRED)', async () => {
    const now = Math.floor(Date.now() / 1000);
    const expiredToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ iat: now - 7200, nbf: now - 7200, exp: now - 600 }),
      primaryRsa.privateKey
    );

    const res = await runMiddlewareChain([authenticate], `Bearer ${expiredToken}`);
    assert.equal(res.statusCode, 401);
    assert.equal(res.jsonBody?.code, 'TOKEN_EXPIRED');
  });

  await t.test('8. Soporta rotación dinámica de claves JWKS (Key Rollover kid nuevo)', async () => {
    activeJwksKeys = [
      exportPublicJwk(primaryRsa.publicKey, 'kid-primary-2026'),
      exportPublicJwk(rotatedRsa.publicKey, 'kid-rotated-2027'),
    ];

    const rotatedToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-rotated-2027' },
      buildValidClaims({ roles: ['Admin'] }),
      rotatedRsa.privateKey
    );

    const res = await runMiddlewareChain(
      [authenticate, requireAnyAppRole],
      `Bearer ${rotatedToken}`
    );
    assert.equal(res.nextCalled, true);
    assert.equal(res.req.authUser?.appRole, 'Administrador_Global');
    assert.equal(res.req.authUser?.tokenMeta.kid, 'kid-rotated-2027');
  });

  await t.test('9. Impide escalada de privilegios mediante scopes scp cuando no hay App Role en roles (403)', async () => {
    const scopeOnlyToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ roles: [], scp: 'Admin Administrador_Global User.ReadWrite.All' }),
      primaryRsa.privateKey
    );

    // Pasa Autenticación (200/next), pero bloqueado en Autorización con 403 NO_APP_ROLE_ASSIGNED
    const authOnly = await runMiddlewareChain([authenticate], `Bearer ${scopeOnlyToken}`);
    assert.equal(authOnly.nextCalled, true);
    assert.equal(authOnly.req.authUser?.appRole, null);

    const withAuthz = await runMiddlewareChain(
      [authenticate, requireAnyAppRole],
      `Bearer ${scopeOnlyToken}`
    );
    assert.equal(withAuthz.statusCode, 403);
    assert.equal(withAuthz.jsonBody?.code, 'NO_APP_ROLE_ASSIGNED');
  });

  await t.test('10. Matriz RBAC exacta para Auditor_Lectura, Administrador_Remediacion y Administrador_Global', async () => {
    const auditorJwt = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ roles: ['Auditor_Lectura'] }),
      primaryRsa.privateKey
    );
    const remediatorJwt = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ roles: ['Administrador_Remediacion'] }),
      primaryRsa.privateKey
    );
    const globalAdminJwt = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({ roles: ['Administrador_Global'] }),
      primaryRsa.privateKey
    );

    const scanGuard = [
      authenticate,
      authorizeRoles(
        'Auditor_Lectura',
        'Administrador_Remediacion',
        'Administrador_Global'
      ),
    ];
    const remediateGuard = [
      authenticate,
      authorizeRoles('Administrador_Remediacion', 'Administrador_Global'),
    ];
    const modulesGuard = [
      authenticate,
      authorizeRoles('Administrador_Global'),
      authorizePermissions('modules:manage', 'tenant:test'),
    ];

    // Auditor_Lectura: Puede escanear/leer, NO puede remediar (403), NO puede gestionar módulos (403)
    assert.equal((await runMiddlewareChain(scanGuard, `Bearer ${auditorJwt}`)).nextCalled, true);
    const audRem = await runMiddlewareChain(remediateGuard, `Bearer ${auditorJwt}`);
    assert.equal(audRem.statusCode, 403);
    assert.equal(audRem.jsonBody?.code, 'INSUFFICIENT_APP_ROLE');
    assert.equal((await runMiddlewareChain(modulesGuard, `Bearer ${auditorJwt}`)).statusCode, 403);

    // Administrador_Remediacion: Puede escanear y remediar, NO puede gestionar módulos (403)
    assert.equal((await runMiddlewareChain(scanGuard, `Bearer ${remediatorJwt}`)).nextCalled, true);
    assert.equal(
      (await runMiddlewareChain(remediateGuard, `Bearer ${remediatorJwt}`)).nextCalled,
      true
    );
    assert.equal(
      (await runMiddlewareChain(modulesGuard, `Bearer ${remediatorJwt}`)).statusCode,
      403
    );

    // Administrador_Global: Acceso total a escaneo, remediación y arquitectura de módulos
    assert.equal((await runMiddlewareChain(scanGuard, `Bearer ${globalAdminJwt}`)).nextCalled, true);
    assert.equal(
      (await runMiddlewareChain(remediateGuard, `Bearer ${globalAdminJwt}`)).nextCalled,
      true
    );
    assert.equal(
      (await runMiddlewareChain(modulesGuard, `Bearer ${globalAdminJwt}`)).nextCalled,
      true
    );
  });

  await t.test('11. Acepta access_token con aud="api://<CLIENT_ID>" y scp="access_as_user", y rechaza azp ajeno', async () => {
    const validApiAccessToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({
        aud: `api://${TEST_CLIENT_ID}`,
        azp: TEST_CLIENT_ID,
        scp: 'access_as_user',
        roles: ['Administrador_Remediacion'],
      }),
      primaryRsa.privateKey
    );

    const okRes = await runMiddlewareChain(
      [authenticate, requireAnyAppRole],
      `Bearer ${validApiAccessToken}`
    );
    assert.equal(okRes.nextCalled, true);
    assert.equal(okRes.req.authUser?.appRole, 'Administrador_Remediacion');
    assert.deepEqual(okRes.req.authUser?.scopes, ['access_as_user']);

    const foreignAzpToken = signTestJwt(
      { alg: 'RS256', typ: 'JWT', kid: 'kid-primary-2026' },
      buildValidClaims({
        aud: TEST_CLIENT_ID,
        azp: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
      }),
      primaryRsa.privateKey
    );

    const badAzpRes = await runMiddlewareChain([authenticate], `Bearer ${foreignAzpToken}`);
    assert.equal(badAzpRes.statusCode, 401);
    assert.equal(badAzpRes.jsonBody?.code, 'UNAUTHORIZED_CLIENT_PARTY');
  });

  await t.test('12. Endurecimiento perimetral: cabeceras HTTP, protección anti-CSRF y Content-Type JSON', () => {
    const headersSet = new Map<string, string>();
    let nextCount = 0;
    let recordedStatus = 200;

    const fakeRes = {
      setHeader(k: string, v: string) {
        headersSet.set(k.toLowerCase(), v);
      },
      status(code: number) {
        recordedStatus = code;
        return fakeRes;
      },
      json() {
        return fakeRes;
      },
    } as unknown as Response;

    applySecurityHeaders({} as Request, fakeRes, () => {
      nextCount++;
    });
    assert.equal(nextCount, 1);
    assert.equal(headersSet.get('x-content-type-options'), 'nosniff');
    assert.equal(headersSet.get('x-frame-options'), 'DENY');
    assert.ok(headersSet.get('cache-control')?.includes('no-store'));

    // Bloquea POST desde navegador sin X-CSRF-Token
    const csrfBlockedReq = {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'http://localhost:3000',
      },
    } as unknown as Request;

    enforceCsrfAndJsonHeaders(csrfBlockedReq, fakeRes, () => {
      nextCount++;
    });
    assert.equal(recordedStatus, 403);

    // Permite POST desde navegador con X-Requested-With + X-CSRF-Token válido
    const csrfValidReq = {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'http://localhost:3000',
        'x-requested-with': 'XMLHttpRequest',
        'x-csrf-token': '0123456789abcdef0123456789abcdef',
      },
    } as unknown as Request;

    enforceCsrfAndJsonHeaders(csrfValidReq, fakeRes, () => {
      nextCount++;
    });
    assert.equal(nextCount, 2);
  });

  await t.test('13. Rate Limiter por ventana deslizante bloquea ráfagas con HTTP 429', () => {
    const limiter = createSlidingWindowRateLimiter({
      windowMs: 60_000,
      maxRequests: 2,
      limiterName: 'test-auth',
    });

    const makeReq = () => ({ ip: '192.168.1.50', headers: {} } as unknown as Request);
    const makeRes = () => {
      const state = { status: 200, headers: {} as Record<string, string> };
      return {
        state,
        res: {
          setHeader(k: string, v: string) {
            state.headers[k] = v;
          },
          status(c: number) {
            state.status = c;
            return this;
          },
          json() {
            return this;
          },
        } as unknown as Response,
      };
    };

    let passed = 0;
    limiter(makeReq(), makeRes().res, () => passed++);
    limiter(makeReq(), makeRes().res, () => passed++);
    assert.equal(passed, 2);

    const third = makeRes();
    limiter(makeReq(), third.res, () => passed++);
    assert.equal(third.state.status, 429);
    assert.ok(Number(third.state.headers['Retry-After']) >= 1);
  });

  await t.test('14. Motor de Risk Score 0-100 pondera MFA, privilegios RBAC, sesiones signInSessionsValidFromDateTime e identidades Guest', () => {
    // 1. Perfil privilegiado con App Role asignado y sin MFA -> Riesgo ALTO (critical -> REVOKE_SESSION)
    const criticalPriv = calculateIdentityRiskProfile({
      accountEnabled: true,
      isGuest: false,
      isPrivileged: true,
      hasValidatorAppRole: true,
      hasCustomAppRoles: true,
      assignedAppsCount: 2,
      hasStrongMfa: false,
      hasPhishingResistantMfa: false,
      onlyWeakSmsMfa: false,
      strongMethodsCount: 0,
      sessionWindowAgeDays: 35,
      passwordAgeDays: 35,
      disablePasswordExpiration: false,
    });
    assert.ok(criticalPriv.riskScore >= 85);
    assert.equal(criticalPriv.riskLabel, 'ALTO');
    assert.equal(criticalPriv.riskType, 'critical');
    assert.equal(criticalPriv.actionCode, 'REVOKE_SESSION');

    // 2. Identidad Externa B2B (#EXT#) sin MFA y sesión > 60 días -> Riesgo ALTO (inactive -> DISABLE_ACCOUNT)
    const staleGuest = calculateIdentityRiskProfile({
      accountEnabled: true,
      isGuest: true,
      isPrivileged: false,
      hasValidatorAppRole: false,
      hasCustomAppRoles: true,
      assignedAppsCount: 2,
      hasStrongMfa: false,
      hasPhishingResistantMfa: false,
      onlyWeakSmsMfa: false,
      strongMethodsCount: 0,
      sessionWindowAgeDays: 87,
      passwordAgeDays: 87,
      disablePasswordExpiration: false,
    });
    assert.ok(staleGuest.riskScore >= 85);
    assert.equal(staleGuest.riskLabel, 'ALTO');
    assert.equal(staleGuest.riskType, 'inactive');
    assert.equal(staleGuest.actionCode, 'DISABLE_ACCOUNT');

    // 3. Usuario estándar activo sin MFA y sesión reciente -> Riesgo MEDIO (mfa -> ENFORCE_MFA)
    const standardNoMfa = calculateIdentityRiskProfile({
      accountEnabled: true,
      isGuest: false,
      isPrivileged: false,
      hasValidatorAppRole: false,
      hasCustomAppRoles: false,
      assignedAppsCount: 0,
      hasStrongMfa: false,
      hasPhishingResistantMfa: false,
      onlyWeakSmsMfa: false,
      strongMethodsCount: 0,
      sessionWindowAgeDays: 5,
      passwordAgeDays: 5,
      disablePasswordExpiration: false,
    });
    assert.equal(standardNoMfa.riskScore, 55);
    assert.equal(standardNoMfa.riskLabel, 'MEDIO');
    assert.equal(standardNoMfa.riskType, 'mfa');
    assert.equal(standardNoMfa.actionCode, 'ENFORCE_MFA');

    // 4. Administrador Global protegido con llave FIDO2 Passkey resistente a phishing -> Riesgo BAJO
    const fidoAdmin = calculateIdentityRiskProfile({
      accountEnabled: true,
      isGuest: false,
      isPrivileged: true,
      hasValidatorAppRole: true,
      hasCustomAppRoles: true,
      assignedAppsCount: 2,
      hasStrongMfa: true,
      hasPhishingResistantMfa: true,
      onlyWeakSmsMfa: false,
      strongMethodsCount: 2,
      sessionWindowAgeDays: 9,
      passwordAgeDays: 32,
      disablePasswordExpiration: false,
    });
    assert.ok(fidoAdmin.riskScore < 25);
    assert.equal(fidoAdmin.riskLabel, 'BAJO');
  });
});
