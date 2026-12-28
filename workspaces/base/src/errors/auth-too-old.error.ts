import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The sign-in (`auth_time`) is older than the route allows. */
@ErrorDef(FQN, {
  message: 'Sign in again',
  status: 403,
  group: 'security',
})
export class AuthTooOldError extends ForbiddenError {}
