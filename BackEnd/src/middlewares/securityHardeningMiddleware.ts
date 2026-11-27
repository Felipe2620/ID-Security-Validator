import { Request, Response, NextFunction } from 'express';
import { CorsOptions } from 'cors';

const DEFAULT_ALLOWED_ORIGINS = [
  'http://localhost:3000',
  'http://127.0.0.1:3000',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
];

export function getAllowedCorsOrigins(): string[] {
  const rawEnv = process.env.CORS_ALLOWED_ORIGINS?.trim();
  if (!rawEnv) {
    return DEFAULT_ALLOWED_ORIGINS;
  }
  return Array.from(
    new Set(
      rawEnv
        .split(',')
        .map((o) => o.trim().replace(/\/+$/, ''))
        .filter(Boolean)
    )
  );
}

export function buildStrictCorsOptions(): CorsOptions {
  const allowedOrigins = getAllowedCorsOrigins();

  return {
    origin: (requestOrigin, callback) => {
      // Permitir herramientas servidor-a-servidor, healthchecks de Docker o scripts CLI sin cabecera Origin
      if (!requestOrigin) {
        return callback(null, true);
      }
      const normalized = requestOrigin.trim().replace(/\/+$/, '');
      if (allowedOrigins.includes(normalized)) {
        return callback(null, true);
      }
      return callback(
        new Error(`Origen CORS bloqueado por política de seguridad: ${requestOrigin}`)
      );
    },
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'Accept',
      'X-Requested-With',
      'X-CSRF-Token',
    ],
    exposedHeaders: ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'Retry-After'],
    maxAge: 600,
  };
}

/**
 * Cabeceras HTTP de endurecimiento perimetral (OWASP REST Security Cheat Sheet).
 */
export const applySecurityHeaders = (
  _req: Request,
  res: Response,
  next: NextFunction
) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader(
    'Cache-Control',
    'no-store, no-cache, must-revalidate, proxy-revalidate'
  );
  res.setHeader('Pragma', 'no-cache');
  return next();
};

/**
 * Protección anti-CSRF basada en cabeceras personalizadas + validación estricta de Content-Type JSON
 * en operaciones de mutación (POST, PUT, PATCH, DELETE).
 */
export const enforceCsrfAndJsonHeaders = (
  req: Request,
  res: Response,
  next: NextFunction
) => {
  const mutatingMethods = ['POST', 'PUT', 'PATCH', 'DELETE'];
  if (!mutatingMethods.includes(req.method.toUpperCase())) {
    return next();
  }

  const contentType = String(req.headers['content-type'] || '').toLowerCase();
  if (!contentType.includes('application/json')) {
    return res.status(415).json({
      status: 'error',
      code: 'UNSUPPORTED_MEDIA_TYPE',
      message:
        'Las peticiones de escritura deben enviarse con Content-Type: application/json.',
    });
  }

  // Si proviene de un navegador (cabecera Origin presente), exigimos las cabeceras anti-CSRF del FrontEnd
  if (req.headers.origin) {
    const requestedWith = String(req.headers['x-requested-with'] || '');
    const csrfToken = String(req.headers['x-csrf-token'] || '').trim();

    if (requestedWith !== 'XMLHttpRequest' || csrfToken.length < 16) {
      return res.status(403).json({
        status: 'error',
        code: 'CSRF_PROTECTION_REJECTED',
        message:
          'Petición bloqueada por protección anti-CSRF: faltan cabeceras de verificación (X-Requested-With / X-CSRF-Token).',
      });
    }
  }

  return next();
};

interface RateLimitOptions {
  windowMs: number;
  maxRequests: number;
  limiterName: string;
}

/**
 * Limitador de tasa por ventana deslizante en memoria para prevenir fuerza bruta o flooding de tokens.
 */
export function createSlidingWindowRateLimiter(options: RateLimitOptions) {
  const hitsByIp = new Map<string, number[]>();
  let cleanupCounter = 0;

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    const windowStart = now - options.windowMs;
    const clientIp =
      (typeof req.ip === 'string' && req.ip) ||
      req.socket?.remoteAddress ||
      'unknown-ip';

    // Limpieza periódica de entradas antiguas para acotar uso de memoria
    cleanupCounter++;
    if (cleanupCounter >= 250) {
      cleanupCounter = 0;
      for (const [key, timestamps] of hitsByIp.entries()) {
        const recent = timestamps.filter((t) => t > windowStart);
        if (recent.length === 0) {
          hitsByIp.delete(key);
        } else {
          hitsByIp.set(key, recent);
        }
      }
    }

    const existing = hitsByIp.get(clientIp) || [];
    const activeWindowHits = existing.filter((t) => t > windowStart);

    if (activeWindowHits.length >= options.maxRequests) {
      const oldestInWindow = activeWindowHits[0] || now;
      const retryAfterSec = Math.max(
        1,
        Math.ceil((oldestInWindow + options.windowMs - now) / 1000)
      );
      res.setHeader('Retry-After', String(retryAfterSec));
      res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
      res.setHeader('X-RateLimit-Remaining', '0');

      return res.status(429).json({
        status: 'error',
        code: 'RATE_LIMIT_EXCEEDED',
        message: `Límite de peticiones excedido en ${options.limiterName}. Intente nuevamente en ${retryAfterSec} segundos.`,
      });
    }

    activeWindowHits.push(now);
    hitsByIp.set(clientIp, activeWindowHits);

    res.setHeader('X-RateLimit-Limit', String(options.maxRequests));
    res.setHeader(
      'X-RateLimit-Remaining',
      String(Math.max(0, options.maxRequests - activeWindowHits.length))
    );

    return next();
  };
}

export const authEndpointRateLimiter = createSlidingWindowRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 25,
  limiterName: 'autenticación OIDC/JWT',
});

export const generalApiRateLimiter = createSlidingWindowRateLimiter({
  windowMs: 60 * 1000,
  maxRequests: 120,
  limiterName: 'API de seguridad',
});
