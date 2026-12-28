import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The authentication level (`acr`) is lower than the route needs. */
@ErrorDef(FQN, {
  message: 'A stronger sign-in is needed',
  status: 403,
  group: 'security',
})
export class AuthLevelTooLowError extends ForbiddenError {}
