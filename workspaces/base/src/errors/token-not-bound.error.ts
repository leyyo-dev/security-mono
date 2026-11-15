import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The token is not bound to a key of the client (`cnf`). */
@ErrorDef({
  message: "A token bound to the client's key is needed",
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.TokenNotBoundError',
})
export class TokenNotBoundError extends ForbiddenError {}
