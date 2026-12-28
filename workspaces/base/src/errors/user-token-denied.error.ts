import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** A user's token where the route takes only machine tokens (a service calling it). */
@ErrorDef(FQN, {
  message: 'Only a service may call this',
  status: 403,
  group: 'security',
})
export class UserTokenDeniedError extends ForbiddenError {}
