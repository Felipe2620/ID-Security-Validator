declare module 'passport' {
  import { RequestHandler } from 'express';

  interface Strategy {
    name?: string;
    authenticate(req: unknown, options?: unknown): void;
  }

  interface AuthenticateOptions {
    session?: boolean;
    [key: string]: unknown;
  }

  type AuthenticateCallback = (
    err: Error | null,
    user?: unknown,
    info?: unknown,
    status?: unknown
  ) => void;

  interface PassportStatic {
    use(strategy: Strategy): this;
    use(name: string, strategy: Strategy): this;
    initialize(options?: { userProperty?: string }): RequestHandler;
    authenticate(
      strategy: string | string[],
      options: AuthenticateOptions,
      callback?: AuthenticateCallback
    ): RequestHandler;
  }

  const passport: PassportStatic;
  export = passport;
}

declare module 'passport-azure-ad' {
  import { Strategy } from 'passport';
  import { EntraTokenPayload } from './auth.js';

  export interface IBearerStrategyOption {
    identityMetadata: string;
    clientID: string;
    audience?: string | string[];
    issuer?: string | string[];
    validateIssuer?: boolean;
    passReqToCallback?: boolean;
    allowMultiAudiencesInToken?: boolean;
    scope?: string[];
    loggingLevel?: 'info' | 'warn' | 'error';
    loggingNoPII?: boolean;
    clockSkew?: number;
  }

  export type VerifyBearerFunction = (
    token: EntraTokenPayload,
    done: (error: Error | null, user?: unknown, info?: unknown) => void
  ) => void;

  export class BearerStrategy implements Strategy {
    name: string;
    constructor(options: IBearerStrategyOption, verify: VerifyBearerFunction);
    authenticate(req: unknown, options?: unknown): void;
  }
}
