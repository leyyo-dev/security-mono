import { ErrorDef, ForbiddenError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The caller may not write some fields of the input; only the field names are given. */
@ErrorDef(FQN, {
  message: 'Not allowed to change {{fields}}',
  status: 403,
  group: 'security',
})
export class FieldAccessDeniedError extends ForbiddenError {}
