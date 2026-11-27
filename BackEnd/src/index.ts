import express from 'express';
import dotenv from 'dotenv';
import cors from 'cors';
import { pool } from './config/db';
import { initializeAuthPassport } from './middlewares/authMiddleware';
import securityRoutes from './routes/securityRoutes';

dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(
  cors({
    origin: true,
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'Accept',
      'X-Requested-With',
      'X-CSRF-Token',
    ],
  })
);
app.use(express.json());
app.use(initializeAuthPassport());

// Endpoint público de salud de la API y de la Base de Datos (para healthchecks de Docker)
app.get('/api/health', async (_req, res) => {
  try {
    const dbResult = await pool.query('SELECT NOW()');
    res.json({
      status: 'online',
      message: 'Identity Perimeter Validator Backend operando correctamente',
      tenant: process.env.TENANT_ID,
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

// Rutas protegidas por Microsoft Entra ID JWT y autorización por claim "Admin"
app.use('/api', securityRoutes);

app.listen(Number(PORT), '0.0.0.0', () => {
  console.log(`⚡️ Servidor Backend escuchando en http://0.0.0.0:${PORT}`);
});
