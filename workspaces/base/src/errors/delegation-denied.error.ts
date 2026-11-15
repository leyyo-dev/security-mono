import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The token was got on behalf of someone (`act`) where the route refuses it. */
@ErrorDef({
  message: 'Acting on behalf of another is not allowed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.DelegationDeniedError',
})
export class DelegationDeniedError extends ForbiddenError {}
