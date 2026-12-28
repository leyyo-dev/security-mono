import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The token has no authorization details (`authorization_details`) of the type the route needs. */
@ErrorDef(FQN, {
  message: 'Authorization details of type {{type}} are needed',
  status: 403,
  group: 'security',
})
export class AuthorizationDetailsRequiredError extends ForbiddenError {}
