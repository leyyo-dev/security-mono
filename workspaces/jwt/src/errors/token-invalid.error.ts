import { ErrorDef, UnauthorizedError } from '@leyyo/core';

/**
 * The token cannot be accepted: malformed, a wrong signature, or a claim that does not fit
 * (`iss`, `aud`, `nbf`, the client). 401.
 */
@ErrorDef({ fqn: 'leyyo.security.TokenInvalidError', message: 'Token invalid' })
export class TokenInvalidError extends UnauthorizedError {}
