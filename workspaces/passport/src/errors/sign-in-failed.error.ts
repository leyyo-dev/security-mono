import { ErrorDef, UnauthorizedError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * The strategy refused the sign-in: the user cancelled it at the identity provider, the `state` of
 * the callback did not match the one of its start (a forged or replayed callback), the code was
 * refused, or the strategy's verify callback answered no user; params `{ strategy }`. 401.
 */
@ErrorDef(FQN, { message: 'Sign-in failed' })
export class SignInFailedError extends UnauthorizedError {}
