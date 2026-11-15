import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** A user's token where the route takes only machine tokens (a service calling it). */
@ErrorDef({
  message: 'Only a service may call this',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.UserTokenDeniedError',
})
export class UserTokenDeniedError extends ForbiddenError {}
