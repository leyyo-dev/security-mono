import { ErrorDef, ForbiddenError } from '@leyyo/core';

/** The caller may not write some fields of the input; only the field names are given. */
@ErrorDef({
  message: 'Not allowed to change {{fields}}',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.FieldAccessDeniedError',
})
export class FieldAccessDeniedError extends ForbiddenError {}
