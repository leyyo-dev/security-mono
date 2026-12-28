import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * Credentials that travel readable (Basic) came over plain HTTP, so anyone on the way could read
 * them: the call is refused without checking them; params `{ scheme }`. 403 (security-7).
 * @see RFC 7617 4
 */
@ErrorDef(FQN, {
  message: 'The {{scheme}} credentials came over plain HTTP; send them over HTTPS',
  status: 403,
  group: 'security',
})
export class PlainTextCredentialsError extends ForbiddenError {}
