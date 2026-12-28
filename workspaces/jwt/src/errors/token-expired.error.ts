import { ErrorDef, UnauthorizedError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The token has expired; a front end refreshes it and calls again. 401. */
@ErrorDef(FQN, { message: 'Token expired' })
export class TokenExpiredError extends UnauthorizedError {}
