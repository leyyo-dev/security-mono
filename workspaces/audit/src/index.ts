import './leyyo/guard.ts';
import { type Audit, auditImpl } from './audit.ts';

/** Records who did what to which record: see `Audit`. */
export const audit: Audit = auditImpl;

export type { Audit, AuditWriter } from './audit.ts';
export { AuditHost } from './audit.host.ts';
export { AuditKindItems, type AuditKind } from './audit-kind.ts';
export { AuditOutcomeItems, type AuditOutcome } from './audit-outcome.ts';
export { Audited, type AuditedOptions } from './audited.ts';
export { AuditConfig } from './config/audit.config.ts';
export { AuditUnavailableError } from './errors/audit-unavailable.error.ts';
export type {
  AuditBy,
  AuditEvent,
  AuditHealth,
  AuditHook,
  AuditInput,
  AuditRecorded,
  AuditRecordRef,
} from './types.ts';
