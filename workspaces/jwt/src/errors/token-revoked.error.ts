import { ErrorDef, UnauthorizedError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * The session (`sid`) or the token (`jti`) was revoked (`isSessionRevoked`, `isTokenRevoked` of
 * `JwtSecurityProvider`); params `{ claim }`. 401.
 */
@ErrorDef(FQN, { message: 'Token revoked' })
export class TokenRevokedError extends UnauthorizedError {}
