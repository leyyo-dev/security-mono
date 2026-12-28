import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The token was got on behalf of someone (`act`) where the route refuses it. */
@ErrorDef(FQN, {
  message: 'Acting on behalf of another is not allowed',
  status: 403,
  group: 'security',
})
export class DelegationDeniedError extends ForbiddenError {}
