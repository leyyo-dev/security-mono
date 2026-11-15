import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The token was not made for this service. */
@ErrorDef({
  message: 'The token is not meant for this service',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AudienceNotAllowedError',
})
export class AudienceNotAllowedError extends ForbiddenError {}
