import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** A claim the call needs is missing or has none of the accepted values. */
@ErrorDef({
  message: 'The claim {{claim}} is not accepted',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.ClaimRequiredError',
})
export class ClaimRequiredError extends ForbiddenError {}
