import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** A gate refused the call; params `{ gate }`. 403. */
@ErrorDef({
  message: 'The gate {{gate}} is closed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.GateClosedError',
})
export class GateClosedError extends ForbiddenError {}
