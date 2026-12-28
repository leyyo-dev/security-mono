import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** A claim the call needs is missing or has none of the accepted values. */
@ErrorDef(FQN, {
  message: 'The claim {{claim}} is not accepted',
  status: 403,
  group: 'security',
})
export class ClaimRequiredError extends ForbiddenError {}
