import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** A gate refused the call; params `{ gate }`. 403. */
@ErrorDef(FQN, {
  message: 'The gate {{gate}} is closed',
  status: 403,
  group: 'security',
})
export class GateClosedError extends ForbiddenError {}
