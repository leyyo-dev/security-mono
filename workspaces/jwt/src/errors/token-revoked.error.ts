import { ErrorDef, UnauthorizedError } from '@leyyo/core';

/**
 * The session (`sid`) or the token (`jti`) was revoked (`jwtAuth.useRevocation`); params
 * `{ claim }`. 401.
 */
@ErrorDef({ fqn: 'leyyo.security.TokenRevokedError', message: 'Token revoked' })
export class TokenRevokedError extends UnauthorizedError {}
