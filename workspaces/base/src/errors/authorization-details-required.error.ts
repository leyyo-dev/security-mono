import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The token has no authorization details (`authorization_details`) of the type the route needs. */
@ErrorDef({
  message: 'Authorization details of type {{type}} are needed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.AuthorizationDetailsRequiredError',
})
export class AuthorizationDetailsRequiredError extends ForbiddenError {}
