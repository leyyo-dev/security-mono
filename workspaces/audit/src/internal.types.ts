import type { AuditEvent, AuditRecorded } from './types.ts';

/** Keeps an event until a receiver took it; `tx` is the transaction of the change. */
export type AuditStore = (event: AuditEvent, tx: unknown) => Promise<void>;

/** What the outbox entry of the package needs of `audit`. */
export interface AuditLeyyo {
  /** Uses a store for what must not be lost. */
  useStore(store: AuditStore): void;
  /** The events with the names of this process, to be stored. */
  wrap(events: readonly AuditEvent[]): AuditRecorded;
  /**
   * Hands stored events to the receivers.
   * @throws {AuditUnavailableError} when none is attached.
   */
  deliver(recorded: AuditRecorded): Promise<void>;
}
