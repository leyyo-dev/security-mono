import { BadRequestError, ErrorDef } from '@leyyo/core';

/** The call carries credentials of more than one scheme. 400. */
@ErrorDef({
  message: 'Send the credentials of one scheme only',
  status: 400,
  group: 'security',
  fqn: 'leyyo.security.MultipleCredentialsError',
})
export class MultipleCredentialsError extends BadRequestError {}
