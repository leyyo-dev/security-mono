import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The token was not made for this service. */
@ErrorDef(FQN, {
  message: 'The token is not meant for this service',
  status: 403,
  group: 'security',
})
export class AudienceNotAllowedError extends ForbiddenError {}
