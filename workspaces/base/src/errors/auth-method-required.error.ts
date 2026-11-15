import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** None of the sign-in methods (`amr`) the route needs. */
@ErrorDef({
  message: 'Sign in with one of {{methods}}',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthMethodRequiredError',
})
export class AuthMethodRequiredError extends ForbiddenError {}
