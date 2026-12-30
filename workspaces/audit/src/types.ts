import type { AuditKind } from './audit-kind.ts';
import type { AuditOutcome } from './audit-outcome.ts';

/** Who did it, from `caller` of `@leyyo/caller`; personal data. A field nobody verified is missing. */
export interface AuditBy {
  /** The user, `sub` of the token. */
  readonly user?: string;
  /** Who acts for the user (a support person, a service). */
  readonly actor?: string;
  /** The client the token was issued to. */
  readonly client?: string;
  /** The organization (tenant) of the call, `caller.tenantId`. */
  readonly tenant?: string;
  /**
   * A digest of the session (SHA-256, 22 characters): the events of one session have the same one,
   * and nobody can use it to be the user.
   */
  readonly session?: string;
}

/** A record an event is about: names only, never a value. */
export interface AuditRecordRef {
  /** What kind of record: the FQN of an entity, a table, `file`. */
  readonly entity: string;
  readonly id: string;
}

/** What code says of an event; who, when and from where come from the running call. */
export interface AuditInput {
  /** What was done, in dot case: `order.export`, `secret.reveal`. */
  readonly action: string;
  /** What sort of work it is; a receiver maps the event to its own schema by it. */
  readonly kind?: AuditKind;
  /** `succeeded` by default. */
  readonly outcome?: AuditOutcome;
  /** The records it was done to. An event names at most 1000 of them, `recordCount` tells them all. */
  readonly records?: readonly AuditRecordRef[];
  /** The names of the fields it touched, never their values. */
  readonly fields?: readonly string[];
  /** The permission it was done by. */
  readonly permission?: string;
  /** Why, as the person or the case said it. It leaves the service as it is: no personal data. */
  readonly reason?: string;
}

/** One audit event. It holds ids and names, never the value of a field. */
export interface AuditEvent extends AuditInput {
  /** The id of the event (a UUID): a receiver that got it twice keeps one. */
  readonly id: string;
  /**
   * Its number within `run`, from 1 on. A gap is an event that was lost. Missing on an event that
   * did not wait in the process (`before: true`, one written through an outbox).
   */
  readonly sequence?: number;
  readonly outcome: AuditOutcome;
  /**
   * When, in UTC.
   * @see ISO 8601
   */
  readonly at: string;
  readonly by: AuditBy;
  /**
   * The address the call came from (`caller.ip`); personal data, left out with
   * `SECURITY_AUDIT_ADDRESS=false`.
   */
  readonly address?: string;
  /** The kind of the call: `http`, `queue`, `cron`. */
  readonly context?: string;
  /** The code that did it, `Class.member`. */
  readonly target?: string;
  /** How many records it was done to, when `records` does not name them all. */
  readonly recordCount?: number;
  /** The name of the error it ended with; never its message. */
  readonly error?: string;
  /** The status a refused call was answered with. */
  readonly status?: number;
  /** The id of the `started` event this one ends. */
  readonly startedId?: string;
  /** How many equal refusals this event stands for; missing for one. */
  readonly count?: number;
  /** When the last of them happened. */
  readonly lastAt?: string;
  readonly correlationId?: string;
}

/** What a receiver gets: the events of one process, oldest first. */
export interface AuditRecorded {
  /** The application's package name without its scope; `unknown` without one. */
  readonly service: string;
  /** The host name: the pod in Kubernetes. */
  readonly pod: string;
  /** The id of the process since its start: `sequence` counts within it. */
  readonly run: string;
  readonly events: readonly AuditEvent[];
  /** How many events this process lost since it last told; missing for none. */
  readonly lost?: number;
}

/**
 * A receiver of the audit events, attached with `audit.hook(...)`. One way: nothing it answers
 * changes what is recorded. A throw means it did not take the events; they are sent again, so one
 * may come twice.
 */
export interface AuditHook {
  recorded?(event: AuditRecorded): void | Promise<void>;
}

/** How the events of this process are doing, since it started. */
export interface AuditHealth {
  /** The events that wait to be handed over. */
  readonly waiting: number;
  /** The tries that failed; each is tried again. */
  readonly failedWrites: number;
  /** The events dropped: too many waited, or the process stopped while no receiver took them. */
  readonly lost: number;
  /** Whether the last try failed. */
  readonly isFailing: boolean;
  /**
   * When a receiver last took events, in UTC.
   * @see ISO 8601
   */
  readonly lastWrittenAt?: string;
}
