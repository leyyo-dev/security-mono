import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** A claim has a value the call refuses. */
@ErrorDef(FQN, {
  message: 'The claim {{claim}} is refused',
  status: 403,
  group: 'security',
})
export class ClaimDeniedError extends ForbiddenError {}
