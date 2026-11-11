import { ErrorDef, UnauthorizedError } from '@leyyo/core';

/** The token has expired; a front end refreshes it and calls again. 401. */
@ErrorDef({ fqn: 'leyyo.security.TokenExpiredError', message: 'Token expired' })
export class TokenExpiredError extends UnauthorizedError {}

/**
 * The token cannot be accepted: malformed, a wrong signature, or a claim that does not fit
 * (`iss`, `aud`, `nbf`, the client). 401.
 */
@ErrorDef({ fqn: 'leyyo.security.TokenInvalidError', message: 'Token invalid' })
export class TokenInvalidError extends UnauthorizedError {}

/**
 * The session (`sid`) or the token (`jti`) was revoked (`jwtAuth.useRevocation`); params
 * `{ claim }`. 401.
 */
@ErrorDef({ fqn: 'leyyo.security.TokenRevokedError', message: 'Token revoked' })
export class TokenRevokedError extends UnauthorizedError {}
