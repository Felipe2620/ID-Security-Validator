import type {
  ContainerStatusItem,
  TeamMemberAccount,
} from '../types/security';

export const INITIAL_UNAUTHENTICATED_USER: TeamMemberAccount = {
  id: '',
  fullName: '',
  shortName: '',
  email: '',
  roleCode: 'Auditor_Lectura',
  roleLabel: 'Sin autenticar',
  avatarBg: '475569',
  initials: '--',
  scopes: [],
  grantedPermissions: [],
  description: 'Sesión no autenticada.',
  permissions: {
    canViewDashboard: false,
    canViewAuditLogs: false,
    canExecuteRemediation: false,
    canManageModulesAndRoles: false,
  },
};

export const INITIAL_CONTAINERS: ContainerStatusItem[] = [
  {
    containerName: 'validator_frontend',
    serviceKey: 'frontend_ui',
    techStack: 'React 19 + TypeScript + Vite 8 + Tailwind CSS',
    endpoint: 'http://localhost:3000',
    statusLabel: 'Sin verificar',
    healthy: false,
  },
  {
    containerName: 'validator_backend',
    serviceKey: 'backend_api',
    techStack: 'Node.js + Express + Verificador JWKS + Graph API',
    endpoint: 'http://localhost:5000/api/health',
    statusLabel: 'Sin verificar',
    healthy: false,
  },
  {
    containerName: 'validator_db',
    serviceKey: 'postgres_db',
    techStack: 'PostgreSQL 15 Alpine',
    endpoint: 'tcp://localhost:5432',
    statusLabel: 'Sin verificar',
    healthy: false,
  },
];
