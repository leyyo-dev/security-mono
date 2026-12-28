import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** None of the sign-in methods (`amr`) the route needs. */
@ErrorDef(FQN, {
  message: 'Sign in with one of {{methods}}',
  status: 403,
  group: 'security',
})
export class AuthMethodRequiredError extends ForbiddenError {}
