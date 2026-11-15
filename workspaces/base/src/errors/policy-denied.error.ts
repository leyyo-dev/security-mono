import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The caller may not do the action on the record. */
@ErrorDef({
  message: 'Not allowed to {{action}}',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.PolicyDeniedError',
})
export class PolicyDeniedError extends ForbiddenError {}
