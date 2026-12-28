import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The caller may not do the action on the record. */
@ErrorDef(FQN, {
  message: 'Not allowed to {{action}}',
  status: 403,
  group: 'security',
})
export class PolicyDeniedError extends ForbiddenError {}
