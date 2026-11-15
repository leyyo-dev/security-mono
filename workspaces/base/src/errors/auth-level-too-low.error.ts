import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The authentication level (`acr`) is lower than the route needs. */
@ErrorDef({
  message: 'A stronger sign-in is needed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthLevelTooLowError',
})
export class AuthLevelTooLowError extends ForbiddenError {}
