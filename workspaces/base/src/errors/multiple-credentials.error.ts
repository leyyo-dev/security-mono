import { BadRequestError, ErrorDef } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The call carries credentials of more than one scheme. 400. */
@ErrorDef(FQN, {
  message: 'Send the credentials of one scheme only',
  status: 400,
  group: 'security',
})
export class MultipleCredentialsError extends BadRequestError {}
