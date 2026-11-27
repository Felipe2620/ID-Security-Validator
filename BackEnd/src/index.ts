import path from 'node:path';
import express, { Request, Response, NextFunction } from 'express';
import dotenv from 'dotenv';
import cors from 'cors';
import { pool } from './config/db';
import {
  applySecurityHeaders,
  buildStrictCorsOptions,
  enforceCsrfAndJsonHeaders,
  generalApiRateLimiter,
  getAllowedCorsOrigins,
} from './middlewares/securityHardeningMiddleware';
import { getDefaultEntraJwksVerifier } from './services/entraJwksVerifier';
import { EntraGraphService } from './services/entraGraphService';
import securityRoutes from './routes/securityRoutes';

dotenv.config();
dotenv.config({ path: path.resolve(process.cwd(), '../.env') });

const app = express();
const PORT = process.env.PORT || 5000;

app.disable('x-powered-by');

// Valida al arranque que TENANT_ID, CLIENT_ID, Issuer, Audience y JWKS URI estén listos
const jwksConfig = getDefaultEntraJwksVerifier().getPublicConfigSummary();

app.use(applySecurityHeaders);
app.use(cors(buildStrictCorsOptions()));
app.use(express.json({ limit: '64kb' }));
app.use('/api', generalApiRateLimiter, enforceCsrfAndJsonHeaders);

// Endpoint público de salud de la API, Base de Datos y contrato OIDC/JWKS
app.get('/api/health', async (_req, res) => {
  try {
    const dbResult = await pool.query('SELECT NOW()');
    res.json({
      status: 'online',
      message: 'Identity Perimeter Validator Backend operando correctamente',
      tenant: jwksConfig.tenantId,
      oidc: {
        issuer: jwksConfig.expectedIssuer,
        audiences: jwksConfig.expectedAudiences,
        apiScope: jwksConfig.apiScopeUri,
        jwksUri: jwksConfig.jwksUri,
        algorithms: jwksConfig.supportedAlgorithms,
      },
      db_time: dbResult.rows[0].now,
    });
  } catch (error) {
    res.status(500).json({
      status: 'error',
      message: 'No se pudo conectar a la base de datos PostgreSQL',
      error: error instanceof Error ? error.message : 'Error desconocido',
    });
  }
});

// Rutas protegidas por:
// 1. Endurecimiento HTTP (CORS estricto, Rate Limit, Anti-CSRF, No-Store)
// 2. Middleware de Autenticación (Firma RS256 vía JWKS ?appid=<CLIENT_ID>, Emisor iss y Receptor aud)
// 3. Middleware de Autorización RBAC (App Roles asignados en el Tenant de Entra ID)
app.use('/api', securityRoutes);

// Manejador global de errores de políticas CORS o JSON malformado
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  if (err.message.startsWith('Origen CORS bloqueado')) {
    return res.status(403).json({
      status: 'error',
      code: 'CORS_ORIGIN_DENIED',
      message: err.message,
    });
  }
  return res.status(400).json({
    status: 'error',
    code: 'BAD_REQUEST_PAYLOAD',
    message: 'El cuerpo de la petición no es válido.',
  });
});

app.listen(Number(PORT), '0.0.0.0', () => {
  console.log(`⚡️ Servidor Backend escuchando en http://0.0.0.0:${PORT}`);
  console.log(
    `🔐 Verificador JWKS activo | Issuer: ${jwksConfig.expectedIssuer} | Audiences: ${jwksConfig.expectedAudiences.join(', ')}`
  );
  console.log(`🛡️  Orígenes CORS permitidos: ${getAllowedCorsOrigins().join(', ')}`);
  void EntraGraphService.warmUpDirectoryCache();
});
