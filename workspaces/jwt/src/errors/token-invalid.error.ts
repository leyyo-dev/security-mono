import { ErrorDef, UnauthorizedError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * The token cannot be accepted: malformed, a wrong signature, or a claim that does not fit
 * (`iss`, `aud`, `nbf`, the client). 401.
 */
@ErrorDef(FQN, { message: 'Token invalid' })
export class TokenInvalidError extends UnauthorizedError {}
