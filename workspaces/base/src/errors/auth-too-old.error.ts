import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The sign-in (`auth_time`) is older than the route allows. */
@ErrorDef({
  message: 'Sign in again',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthTooOldError',
})
export class AuthTooOldError extends ForbiddenError {}
