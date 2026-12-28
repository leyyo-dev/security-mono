import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The token is not bound to a key of the client (`cnf`). */
@ErrorDef(FQN, {
  message: "A token bound to the client's key is needed",
  status: 403,
  group: 'security',
})
export class TokenNotBoundError extends ForbiddenError {}
