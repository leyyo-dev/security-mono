import { ErrorDef, UnauthorizedError } from '@leyyo/core';

/** The token has expired; a front end refreshes it and calls again. 401. */
@ErrorDef({ fqn: 'leyyo.security.TokenExpiredError', message: 'Token expired' })
export class TokenExpiredError extends UnauthorizedError {}
