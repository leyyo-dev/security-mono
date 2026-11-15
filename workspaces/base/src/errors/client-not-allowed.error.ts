import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The client the token was issued to is not one this route accepts. */
@ErrorDef({
  message: 'This client is not allowed',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.ClientNotAllowedError',
})
export class ClientNotAllowedError extends ForbiddenError {}
