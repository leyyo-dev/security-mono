import { BadGatewayError, ErrorDef } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * The identity provider could not be asked: the strategy failed on the way (a network error, an
 * answer it could not read) or a step took longer than `SECURITY_PASSPORT_TIMEOUT_MS`; params
 * `{ strategy, reason }` (`error`, `timeout`). 502, never the user's fault.
 */
@ErrorDef(FQN, { message: 'Sign-in unavailable' })
export class SignInUnavailableError extends BadGatewayError {}
