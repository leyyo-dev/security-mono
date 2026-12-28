import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The client the token was issued to is not one this route accepts. */
@ErrorDef(FQN, {
  message: 'This client is not allowed',
  status: 403,
  group: 'security',
})
export class ClientNotAllowedError extends ForbiddenError {}
