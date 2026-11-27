import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';
import {
  EntraJwtHeader,
  EntraTokenPayload,
  VerifiedTokenMetadata,
} from '../types/auth';

dotenv.config();
dotenv.config({ path: path.resolve(process.cwd(), '../.env') });

export type JwtVerificationErrorCode =
  | 'MALFORMED_JWT'
  | 'MICROSOFT_GRAPH_TOKEN_NOT_ACCEPTED'
  | 'UNSUPPORTED_ALGORITHM'
  | 'MISSING_KEY_ID'
  | 'JWKS_FETCH_ERROR'
  | 'SIGNING_KEY_NOT_FOUND'
  | 'INVALID_SIGNATURE'
  | 'INVALID_ISSUER'
  | 'INVALID_TENANT'
  | 'INVALID_AUDIENCE'
  | 'UNAUTHORIZED_CLIENT_PARTY'
  | 'TOKEN_EXPIRED'
  | 'TOKEN_NOT_YET_VALID'
  | 'INVALID_ISSUED_AT'
  | 'MISSING_SUBJECT_CLAIM';

export class JwtVerificationError extends Error {
  public readonly code: JwtVerificationErrorCode;
  public readonly statusCode: number;
  public readonly details?: Record<string, unknown>;

  constructor(
    code: JwtVerificationErrorCode,
    message: string,
    details?: Record<string, unknown>,
    statusCode = 401
  ) {
    super(message);
    this.name = 'JwtVerificationError';
    this.code = code;
    this.statusCode = statusCode;
    this.details = details;
  }
}

export interface JwksVerifierConfig {
  tenantId: string;
  clientId: string;
  expectedIssuer: string;
  expectedAudiences: string[];
  oidcDiscoveryUri: string;
  defaultJwksUri: string;
  explicitJwksUri?: string;
  clockToleranceSec: number;
  jwksCacheTtlMs: number;
  jwksForceRefreshCooldownMs: number;
}

interface RawJwkItem {
  kty?: string;
  use?: string;
  kid?: string;
  x5t?: string;
  n?: string;
  e?: string;
  x5c?: string[];
  alg?: string;
  issuer?: string;
}

interface JwksCacheState {
  keysByKid: Map<string, crypto.KeyObject>;
  primaryKids: string[];
  jwksUri: string;
  fetchedAtMs: number;
  lastForceRefreshMs: number;
  inFlightFetch: Promise<void> | null;
}

const MAX_JWT_LENGTH_BYTES = 16_384;
const BASE64URL_SEGMENT_REGEX = /^[A-Za-z0-9_-]+$/;

function normalizeIssuerUrl(rawIssuer: string): string {
  const trimmed = rawIssuer.trim();
  if (trimmed.endsWith('/v2.0/')) {
    return trimmed.slice(0, -1);
  }
  return trimmed;
}

export function buildVerifierConfigFromEnv(
  overrides?: Partial<JwksVerifierConfig> & { expectedAudience?: string }
): JwksVerifierConfig {
  const tenantId = (overrides?.tenantId ?? process.env.TENANT_ID ?? '').trim();
  const clientId = (overrides?.clientId ?? process.env.CLIENT_ID ?? '').trim();

  if (!tenantId || !clientId) {
    throw new Error(
      'Configuración OIDC incompleta: TENANT_ID y CLIENT_ID son obligatorios para inicializar el verificador JWKS de Entra ID.'
    );
  }

  const rawIssuer = (
    overrides?.expectedIssuer ??
    process.env.AZURE_ISSUER ??
    `https://login.microsoftonline.com/${tenantId}/v2.0`
  ).trim();

  const expectedIssuer = normalizeIssuerUrl(rawIssuer);

  let expectedAudiences: string[];
  if (overrides?.expectedAudiences && overrides.expectedAudiences.length > 0) {
    expectedAudiences = overrides.expectedAudiences;
  } else if (overrides?.expectedAudience) {
    expectedAudiences = [overrides.expectedAudience.trim()];
  } else if (process.env.AZURE_AUDIENCE && process.env.AZURE_AUDIENCE.trim()) {
    expectedAudiences = process.env.AZURE_AUDIENCE.split(',')
      .map((a) => a.trim())
      .filter(Boolean);
  } else {
    // Soporta tanto el Application (Client) ID directo (estándar v2.0) como el Application ID URI (api://<CLIENT_ID>)
    expectedAudiences = Array.from(new Set([clientId, `api://${clientId}`]));
  }

  const explicitJwksUri =
    (overrides?.explicitJwksUri ?? process.env.AZURE_JWKS_URI ?? '').trim() ||
    undefined;

  const encodedTenant = encodeURIComponent(tenantId);
  const encodedAppId = encodeURIComponent(clientId);

  return {
    tenantId,
    clientId,
    expectedIssuer,
    expectedAudiences,
    // Incluye ?appid=<CLIENT_ID> según recomendación oficial de Microsoft Entra ID
    // para obtener las claves públicas de firma exactas vinculadas al App Registration
    oidcDiscoveryUri:
      overrides?.oidcDiscoveryUri ??
      `https://login.microsoftonline.com/${encodedTenant}/v2.0/.well-known/openid-configuration?appid=${encodedAppId}`,
    defaultJwksUri:
      overrides?.defaultJwksUri ??
      `https://login.microsoftonline.com/${encodedTenant}/discovery/v2.0/keys?appid=${encodedAppId}`,
    explicitJwksUri,
    clockToleranceSec: overrides?.clockToleranceSec ?? 60,
    jwksCacheTtlMs: overrides?.jwksCacheTtlMs ?? 60 * 60 * 1000, // 1 hora
    jwksForceRefreshCooldownMs: overrides?.jwksForceRefreshCooldownMs ?? 30 * 1000, // 30s anti-DoS
  };
}

function decodeBase64UrlToBuffer(segment: string): Buffer {
  if (!segment || !BASE64URL_SEGMENT_REGEX.test(segment)) {
    throw new JwtVerificationError(
      'MALFORMED_JWT',
      'El token JWT contiene caracteres inválidos fuera del alfabeto Base64URL.'
    );
  }
  return Buffer.from(segment, 'base64url');
}

function decodeJsonSegment<T extends object>(segment: string, partName: string): T {
  try {
    const rawJson = decodeBase64UrlToBuffer(segment).toString('utf8');
    const parsed: unknown = JSON.parse(rawJson);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      throw new Error(`El segmento ${partName} no es un objeto JSON.`);
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof JwtVerificationError) {
      throw err;
    }
    throw new JwtVerificationError(
      'MALFORMED_JWT',
      `No fue posible decodificar el ${partName} del token JWT.`
    );
  }
}

function convertJwkToPublicKey(jwk: RawJwkItem): crypto.KeyObject | null {
  try {
    if (jwk.kty !== 'RSA') {
      return null;
    }
    if (jwk.use && jwk.use !== 'sig') {
      return null;
    }

    if (typeof jwk.n === 'string' && typeof jwk.e === 'string') {
      return crypto.createPublicKey({
        key: {
          kty: 'RSA',
          n: jwk.n,
          e: jwk.e,
        },
        format: 'jwk',
      });
    }

    if (Array.isArray(jwk.x5c) && typeof jwk.x5c[0] === 'string') {
      const certBody = jwk.x5c[0].match(/.{1,64}/g)?.join('\n') ?? jwk.x5c[0];
      const pem = `-----BEGIN CERTIFICATE-----\n${certBody}\n-----END CERTIFICATE-----\n`;
      return crypto.createPublicKey(pem);
    }

    return null;
  } catch {
    return null;
  }
}

export class EntraJwksVerifier {
  private readonly config: JwksVerifierConfig;
  private readonly cache: JwksCacheState;

  constructor(
    customConfig?: Partial<JwksVerifierConfig> & { expectedAudience?: string }
  ) {
    this.config = buildVerifierConfigFromEnv(customConfig);
    this.cache = {
      keysByKid: new Map<string, crypto.KeyObject>(),
      primaryKids: [],
      jwksUri: this.config.explicitJwksUri ?? this.config.defaultJwksUri,
      fetchedAtMs: 0,
      lastForceRefreshMs: 0,
      inFlightFetch: null,
    };
  }

  public getPublicConfigSummary() {
    return {
      tenantId: this.config.tenantId,
      clientId: this.config.clientId,
      expectedIssuer: this.config.expectedIssuer,
      expectedAudience: this.config.expectedAudiences[0],
      expectedAudiences: this.config.expectedAudiences,
      apiScopeUri: `api://${this.config.clientId}/access_as_user`,
      oidcDiscoveryUri: this.config.oidcDiscoveryUri,
      jwksUri: this.cache.jwksUri,
      supportedAlgorithms: ['RS256'] as const,
      cachedKeyIds: this.cache.primaryKids,
      cachedKeyIdsCount: this.cache.primaryKids.length,
    };
  }

  /**
   * Fuerza o comprueba en vivo la descarga de metadatos OIDC y llaves públicas JWKS
   * vinculadas al App Registration (`?appid=<CLIENT_ID>`) desde Microsoft Entra ID.
   */
  public async probeLiveJwksEndpoint() {
    await this.refreshJwksKeys(false);
    return {
      connected: true,
      tenantId: this.config.tenantId,
      clientId: this.config.clientId,
      expectedIssuer: this.config.expectedIssuer,
      expectedAudiences: this.config.expectedAudiences,
      jwksUri: this.cache.jwksUri,
      activeKeyIds: this.cache.primaryKids,
      keysLoadedCount: this.cache.primaryKids.length,
      fetchedAt: new Date(this.cache.fetchedAtMs).toISOString(),
    };
  }

  private async resolveJwksUri(): Promise<string> {
    if (this.config.explicitJwksUri) {
      return this.config.explicitJwksUri;
    }

    try {
      const discoveryRes = await fetch(this.config.oidcDiscoveryUri, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });

      if (discoveryRes.ok) {
        const metadata = (await discoveryRes.json()) as { jwks_uri?: unknown };
        if (typeof metadata.jwks_uri === 'string' && metadata.jwks_uri.startsWith('https://')) {
          const parsedUrl = new URL(metadata.jwks_uri);
          if (
            parsedUrl.hostname === 'login.microsoftonline.com' ||
            parsedUrl.hostname.endsWith('.microsoftonline.com')
          ) {
            // Asegurar que conserve ?appid=<CLIENT_ID> para llaves específicas de la aplicación
            if (!parsedUrl.searchParams.has('appid')) {
              parsedUrl.searchParams.set('appid', this.config.clientId);
            }
            return parsedUrl.toString();
          }
        }
      }
    } catch {
      // Fallback directo al endpoint JWKS v2.0 con ?appid=<CLIENT_ID>
    }

    return this.config.defaultJwksUri;
  }

  private async refreshJwksKeys(isForcedRotation = false): Promise<void> {
    if (this.cache.inFlightFetch) {
      return this.cache.inFlightFetch;
    }

    const fetchTask = (async () => {
      try {
        const targetJwksUri = await this.resolveJwksUri();
        const response = await fetch(targetJwksUri, {
          method: 'GET',
          headers: { Accept: 'application/json' },
          signal: AbortSignal.timeout(6000),
        });

        if (!response.ok) {
          throw new Error(
            `El endpoint JWKS de Microsoft Entra ID respondió HTTP ${response.status}.`
          );
        }

        const body = (await response.json()) as { keys?: unknown };
        if (!Array.isArray(body.keys) || body.keys.length === 0) {
          throw new Error('El documento JWKS devuelto no contiene claves públicas válidas.');
        }

        const nextMap = new Map<string, crypto.KeyObject>();
        const discoveredKids: string[] = [];

        for (const rawKey of body.keys as RawJwkItem[]) {
          const publicKey = convertJwkToPublicKey(rawKey);
          if (!publicKey) continue;

          if (typeof rawKey.kid === 'string' && rawKey.kid.trim()) {
            const cleanKid = rawKey.kid.trim();
            nextMap.set(cleanKid, publicKey);
            discoveredKids.push(cleanKid);
          }
          if (
            typeof rawKey.x5t === 'string' &&
            rawKey.x5t.trim() &&
            !nextMap.has(rawKey.x5t.trim())
          ) {
            nextMap.set(rawKey.x5t.trim(), publicKey);
          }
        }

        if (nextMap.size === 0) {
          throw new Error('Ninguna clave RSA válida pudo extraerse del JWKS de Entra ID.');
        }

        const now = Date.now();
        this.cache.keysByKid = nextMap;
        this.cache.primaryKids = discoveredKids;
        this.cache.jwksUri = targetJwksUri;
        this.cache.fetchedAtMs = now;
        if (isForcedRotation) {
          this.cache.lastForceRefreshMs = now;
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : 'Error de red consultando JWKS';
        throw new JwtVerificationError(
          'JWKS_FETCH_ERROR',
          `No se pudieron obtener las claves públicas de firma (JWKS) del Tenant de Entra ID: ${reason}`
        );
      } finally {
        this.cache.inFlightFetch = null;
      }
    })();

    this.cache.inFlightFetch = fetchTask;
    return fetchTask;
  }

  private async getSigningPublicKey(kid: string): Promise<crypto.KeyObject> {
    const now = Date.now();
    const isCacheExpired =
      this.cache.keysByKid.size === 0 ||
      now - this.cache.fetchedAtMs > this.config.jwksCacheTtlMs;

    if (isCacheExpired) {
      await this.refreshJwksKeys(false);
    }

    const cachedKey = this.cache.keysByKid.get(kid);
    if (cachedKey) {
      return cachedKey;
    }

    if (now - this.cache.lastForceRefreshMs >= this.config.jwksForceRefreshCooldownMs) {
      await this.refreshJwksKeys(true);
      const rotatedKey = this.cache.keysByKid.get(kid);
      if (rotatedKey) {
        return rotatedKey;
      }
    }

    throw new JwtVerificationError(
      'SIGNING_KEY_NOT_FOUND',
      `La clave pública con identificador (kid="${kid}") no existe en el JWKS oficial del App Registration en Entra ID.`,
      { kid, jwksUri: this.cache.jwksUri, availableKids: this.cache.primaryKids }
    );
  }

  /**
   * Verifica de principio a fin un JWT (access_token de nuestra API o id_token) emitido por Entra ID:
   * 1. Estructura JWS y algoritmo estricto RS256 (previene alg=none y confusión HS256).
   * 2. Firma criptográfica RSA-SHA256 contra la clave pública JWKS del App Registration (?appid=<CLIENT_ID>).
   * 3. Emisor estricto v2.0 (iss) y aislamiento de directorio (tid).
   * 4. Receptor estricto (aud === CLIENT_ID o api://CLIENT_ID) + validación de parte autorizada (azp/appid).
   * 5. Vigencia temporal (exp, nbf, iat) e identidad del sujeto (oid / sub).
   */
  public async verifyJwt(rawToken: string): Promise<{
    header: EntraJwtHeader;
    payload: EntraTokenPayload;
    metadata: VerifiedTokenMetadata;
  }> {
    const trimmed = rawToken.trim();
    if (!trimmed || Buffer.byteLength(trimmed, 'utf8') > MAX_JWT_LENGTH_BYTES) {
      throw new JwtVerificationError(
        'MALFORMED_JWT',
        'El token JWT está vacío o excede el tamaño máximo permitido (16 KB).'
      );
    }

    const segments = trimmed.split('.');
    if (segments.length !== 3) {
      throw new JwtVerificationError(
        'MALFORMED_JWT',
        'Formato JWT inválido: se esperaban exactamente 3 segmentos JWS (header.payload.signature).'
      );
    }

    const [encodedHeader, encodedPayload, encodedSignature] = segments;
    if (!encodedHeader || !encodedPayload || !encodedSignature) {
      throw new JwtVerificationError(
        'MALFORMED_JWT',
        'Token JWT incompleto: los segmentos header, payload y signature no pueden estar vacíos.'
      );
    }

    const header = decodeJsonSegment<EntraJwtHeader>(encodedHeader, 'header');
    const payload = decodeJsonSegment<EntraTokenPayload>(encodedPayload, 'payload');
    const signatureBuffer = decodeBase64UrlToBuffer(encodedSignature);

    // Detectar si por error se envió un access_token destinado a Microsoft Graph (contiene 'nonce' en header JWS)
    if (typeof header.nonce === 'string' && header.nonce.length > 0) {
      throw new JwtVerificationError(
        'MICROSOFT_GRAPH_TOKEN_NOT_ACCEPTED',
        `El token recibido es un access_token destinado a Microsoft Graph (contiene nonce interno en cabecera) y no un JWT emitido para esta API. Solicite el scope "api://${this.config.clientId}/access_as_user".`,
        {
          receivedAudience: payload.aud,
          expectedAudiences: this.config.expectedAudiences,
        }
      );
    }

    // 1. Pinning estricto de algoritmo asimétrico RS256
    if (header.alg !== 'RS256') {
      throw new JwtVerificationError(
        'UNSUPPORTED_ALGORITHM',
        `Algoritmo de firma no permitido ("${String(
          header.alg ?? 'none'
        )}"). Solo se acepta firma asimétrica RS256 validada por JWKS.`,
        { receivedAlg: header.alg, requiredAlg: 'RS256' }
      );
    }

    const kid =
      (typeof header.kid === 'string' && header.kid.trim()) ||
      (typeof header.x5t === 'string' && header.x5t.trim()) ||
      '';

    if (!kid) {
      throw new JwtVerificationError(
        'MISSING_KEY_ID',
        'El encabezado del JWT no incluye el identificador de clave pública (kid) requerido para consultar JWKS.'
      );
    }

    // 2. Verificación criptográfica de firma digital RSA-SHA256 con la clave pública del JWKS
    const publicKey = await this.getSigningPublicKey(kid);
    const signingInput = Buffer.from(`${encodedHeader}.${encodedPayload}`, 'utf8');
    const isSignatureValid = crypto.verify(
      'RSA-SHA256',
      signingInput,
      publicKey,
      signatureBuffer
    );

    if (!isSignatureValid) {
      throw new JwtVerificationError(
        'INVALID_SIGNATURE',
        'Firma criptográfica del JWT inválida: el contenido del token fue alterado o no corresponde a la clave privada del emisor en Entra ID.'
      );
    }

    // 3. Validación estricta del Emisor (Issuer `iss`) y Tenant (`tid`)
    const tokenIssuer = typeof payload.iss === 'string' ? normalizeIssuerUrl(payload.iss) : '';
    if (!tokenIssuer || tokenIssuer !== this.config.expectedIssuer) {
      const isV1StsIssuer = tokenIssuer.startsWith('https://sts.windows.net/');
      const v1Hint = isV1StsIssuer
        ? ' Nota: Se detectó un token v1.0 (sts.windows.net); asegúrese de configurar "requestedAccessTokenVersion": 2 (o "accessTokenAcceptedVersion": 2) en el Manifiesto del App Registration en Azure Portal.'
        : '';

      throw new JwtVerificationError(
        'INVALID_ISSUER',
        `Emisor (iss) del JWT no autorizado. Se esperaba "${this.config.expectedIssuer}" y se recibió "${
          payload.iss ?? 'ninguno'
        }".${v1Hint}`,
        {
          expectedIssuer: this.config.expectedIssuer,
          receivedIssuer: payload.iss ?? null,
          tokenVersion: payload.ver ?? null,
        }
      );
    }

    const tokenTenantId = typeof payload.tid === 'string' ? payload.tid.trim() : '';
    if (
      !tokenTenantId ||
      tokenTenantId.toLowerCase() !== this.config.tenantId.toLowerCase()
    ) {
      throw new JwtVerificationError(
        'INVALID_TENANT',
        `El Tenant ID del token (tid="${tokenTenantId || 'vacío'}") no coincide con el Tenant configurado en el servidor.`,
        {
          expectedTenantId: this.config.tenantId,
          receivedTenantId: tokenTenantId || null,
        }
      );
    }

    // 4. Validación estricta del Receptor (Audience `aud`) y Parte Autorizada (`azp` / `appid`)
    const allowedAudiencesLower = this.config.expectedAudiences.map((a) =>
      a.toLowerCase()
    );
    let matchedAudience = '';

    if (typeof payload.aud === 'string') {
      const candidate = payload.aud.trim();
      if (allowedAudiencesLower.includes(candidate.toLowerCase())) {
        matchedAudience = candidate;
      }
    } else if (Array.isArray(payload.aud)) {
      const found = payload.aud.find(
        (item): item is string =>
          typeof item === 'string' &&
          allowedAudiencesLower.includes(item.trim().toLowerCase())
      );
      if (found) {
        matchedAudience = found.trim();
      }
    }

    if (!matchedAudience) {
      throw new JwtVerificationError(
        'INVALID_AUDIENCE',
        `Receptor (aud) del JWT inválido. Este token no fue emitido para esta aplicación (se esperaba [${this.config.expectedAudiences.join(
          ' | '
        )}]).`,
        {
          expectedAudiences: this.config.expectedAudiences,
          receivedAudience: payload.aud ?? null,
        }
      );
    }

    // Si el token incluye `azp` (v2.0) o `appid` (v1.0), validamos que provenga de nuestro App Registration
    const authorizedParty =
      (typeof payload.azp === 'string' && payload.azp.trim()) ||
      (typeof payload.appid === 'string' && payload.appid.trim()) ||
      '';

    if (
      authorizedParty &&
      authorizedParty.toLowerCase() !== this.config.clientId.toLowerCase()
    ) {
      throw new JwtVerificationError(
        'UNAUTHORIZED_CLIENT_PARTY',
        `La aplicación cliente emisora de la solicitud (azp="${authorizedParty}") no está autorizada para consumir este Backend.`,
        {
          expectedClientId: this.config.clientId,
          receivedAzp: authorizedParty,
        }
      );
    }

    // 5. Validación de vigencia temporal (exp, nbf, iat)
    const nowSec = Math.floor(Date.now() / 1000);
    const skew = this.config.clockToleranceSec;

    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
      throw new JwtVerificationError(
        'TOKEN_EXPIRED',
        'El token JWT carece de fecha de expiración (exp) válida.'
      );
    }

    if (nowSec > payload.exp + skew) {
      throw new JwtVerificationError(
        'TOKEN_EXPIRED',
        'El token JWT ha expirado. Inicie sesión nuevamente en Microsoft Entra ID para obtener un token vigente.',
        {
          expiredAt: new Date(payload.exp * 1000).toISOString(),
          serverTime: new Date(nowSec * 1000).toISOString(),
        }
      );
    }

    if (typeof payload.nbf === 'number' && Number.isFinite(payload.nbf)) {
      if (nowSec + skew < payload.nbf) {
        throw new JwtVerificationError(
          'TOKEN_NOT_YET_VALID',
          'El token JWT aún no entra en vigencia (claim nbf en el futuro).',
          {
            notBefore: new Date(payload.nbf * 1000).toISOString(),
            serverTime: new Date(nowSec * 1000).toISOString(),
          }
        );
      }
    }

    if (typeof payload.iat === 'number' && Number.isFinite(payload.iat)) {
      if (payload.iat > nowSec + skew) {
        throw new JwtVerificationError(
          'INVALID_ISSUED_AT',
          'El claim de emisión (iat) del token JWT es inválido (fecha futura).'
        );
      }
    }

    // 6. Validación del identificador único de identidad en Entra ID (oid / sub)
    const hasValidSubject =
      (typeof payload.oid === 'string' && payload.oid.trim().length > 0) ||
      (typeof payload.sub === 'string' && payload.sub.trim().length > 0);

    if (!hasValidSubject) {
      throw new JwtVerificationError(
        'MISSING_SUBJECT_CLAIM',
        'El token JWT no contiene un identificador de identidad válido (oid o sub).'
      );
    }

    return {
      header,
      payload,
      metadata: {
        alg: 'RS256',
        kid,
        issuer: tokenIssuer,
        audience: matchedAudience,
        tenantId: tokenTenantId,
        issuedAt: typeof payload.iat === 'number' ? payload.iat : undefined,
        notBefore: typeof payload.nbf === 'number' ? payload.nbf : undefined,
        expiresAt: payload.exp,
        jwksUri: this.cache.jwksUri,
      },
    };
  }
}

let defaultVerifierInstance: EntraJwksVerifier | null = null;

export function getDefaultEntraJwksVerifier(): EntraJwksVerifier {
  if (!defaultVerifierInstance) {
    defaultVerifierInstance = new EntraJwksVerifier();
  }
  return defaultVerifierInstance;
}
