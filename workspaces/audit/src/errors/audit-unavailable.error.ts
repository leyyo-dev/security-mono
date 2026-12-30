import { ErrorDef, ServiceUnavailableError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * An audit event could not be written, so the work that needs it first (`before: true`,
 * `audit.write`) did not run; params `{ action }`. 503.
 */
@ErrorDef(FQN, { message: 'The audit event could not be written' })
export class AuditUnavailableError extends ServiceUnavailableError {}
