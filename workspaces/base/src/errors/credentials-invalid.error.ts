import { ErrorDef, UnauthorizedError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * A credential of a scheme (a user and a password, an API key) is malformed or wrong; never
 * says which part. 401.
 */
@ErrorDef(FQN, {
  message: 'The credentials are not valid',
  group: 'security',
})
export class CredentialsInvalidError extends UnauthorizedError {}
