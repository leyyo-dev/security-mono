import { ErrorDef, UnauthorizedError } from '@leyyo/core';

/**
 * A credential of a scheme (a user and a password, an API key) is malformed or wrong; never
 * says which part. 401.
 */
@ErrorDef({
  message: 'The credentials are not valid',
  group: 'security',
  fqn: 'leyyo.security.CredentialsInvalidError',
})
export class CredentialsInvalidError extends UnauthorizedError {}
