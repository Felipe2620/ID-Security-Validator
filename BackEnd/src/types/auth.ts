export interface EntraTokenPayload {
  aud?: string;
  iss?: string;
  iat?: number;
  nbf?: number;
  exp?: number;
  tid?: string;
  oid?: string;
  sub?: string;
  name?: string;
  preferred_username?: string;
  upn?: string;
  email?: string;
  roles?: string[];
  scp?: string;
  wids?: string[];
  azp?: string;
  appid?: string;
  ver?: string;
  [key: string]: unknown;
}

export interface AuthenticatedEntraUser {
  oid: string;
  upn: string;
  name: string;
  tenantId: string;
  roles: string[];
  scopes: string[];
  isAdmin: boolean;
  rawClaims: EntraTokenPayload;
}

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthenticatedEntraUser;
    }
  }
}
