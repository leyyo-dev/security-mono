import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** A machine token (no user) where the route needs a user. */
@ErrorDef({
  message: 'A signed-in user is needed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.MachineTokenDeniedError',
})
export class MachineTokenDeniedError extends ForbiddenError {}
