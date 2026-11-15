import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** A claim has a value the call refuses. */
@ErrorDef({
  message: 'The claim {{claim}} is refused',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.ClaimDeniedError',
})
export class ClaimDeniedError extends ForbiddenError {}
