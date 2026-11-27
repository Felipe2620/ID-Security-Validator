import type {
  AuditLogEntry,
  ContainerStatusItem,
  SecScoreRecord,
  TeamMemberAccount,
  VulnerableIdentity,
} from '../types/security';

export const INITIAL_IDENTITIES: VulnerableIdentity[] = [];
export const EXTRA_GRAPH_IDENTITIES: VulnerableIdentity[] = [];
export const INITIAL_AUDIT_LOGS: AuditLogEntry[] = [];
export const MONTHLY_SEC_SCORE_HIST: SecScoreRecord[] = [];
export const WEEKLY_SEC_SCORE_HIST: SecScoreRecord[] = [];

export const INITIAL_UNAUTHENTICATED_USER: TeamMemberAccount = {
  id: 'entra-admin-pending',
  fullName: 'Administrador Entra ID',
  shortName: 'Admin',
  email: 'admin@entraid.onmicrosoft.com',
  roleCode: 'Administrador_Global',
  roleLabel: 'Admin Entra ID',
  avatarBg: '0284c7',
  initials: 'AD',
  scopes: ['Admin'],
  description:
    'Sesión autenticada con Microsoft Entra ID (MSAL OAuth 2.0 PKCE) con validación de claims JWT.',
  permissions: {
    canViewDashboard: true,
    canViewAuditLogs: true,
    canExecuteRemediation: true,
    canManageModulesAndRoles: true,
  },
};

export const INITIAL_CONTAINERS: ContainerStatusItem[] = [
  {
    containerName: 'validator_frontend',
    serviceKey: 'frontend_ui',
    techStack: 'React 19 + TypeScript + Vite 8 + Tailwind CSS',
    endpoint: 'http://localhost:3000',
    statusLabel: 'Operativo',
    healthy: true,
  },
  {
    containerName: 'validator_backend',
    serviceKey: 'backend_api',
    techStack: 'Node.js + Express + Servicio de Validación',
    endpoint: 'http://localhost:5000/api/health',
    statusLabel: 'Operativo',
    healthy: true,
  },
  {
    containerName: 'validator_db',
    serviceKey: 'postgres_db',
    techStack: 'PostgreSQL 15 Alpine',
    endpoint: 'tcp://localhost:5432',
    statusLabel: 'Conectado',
    healthy: true,
  },
];
