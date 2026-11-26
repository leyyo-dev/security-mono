import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../namespace.ts';

/** A machine token (no user) where the route needs a user. */
@ErrorDef(FQN, {
  message: 'A signed-in user is needed',
  status: 403,
  group: 'security',
})
export class MachineTokenDeniedError extends ForbiddenError {}
