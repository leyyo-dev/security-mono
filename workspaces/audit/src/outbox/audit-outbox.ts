import '../leyyo/guard.ts';
import { outboxes, outboxTargets, type OutboxTransaction } from '@leyyo/outbox';
import { auditImpl } from '../audit.ts';
import type { AuditRecorded } from '../types.ts';

/** The target of the audit events in `outboxTargets`. */
const TARGET = 'audit';

/** Keeps the audit events that must not be lost in an outbox until a receiver took them. */
export interface AuditOutbox {
  /**
   * Writes the events of `@Audited`, `audit.write` and `audit.in(tx)` into an outbox the
   * application attached (`main` by default). Its relay hands them to the receivers and tries again
   * while they cannot be reached. Call it once at startup.
   */
  use(name?: string): void;
}

class AuditOutboxImpl implements AuditOutbox {
  use(name = 'main'): void {
    if (!outboxTargets.has(TARGET)) {
      outboxTargets.define(TARGET, {
        send: (message) => auditImpl.$leyyo.deliver(message.payload as AuditRecorded),
      });
    }
    auditImpl.$leyyo.useStore(async (event, tx) => {
      await outboxes
        .get(name)
        .in(tx as OutboxTransaction | undefined)
        .send(TARGET, event.action, auditImpl.$leyyo.wrap([event]));
    });
  }
}

/** Keeps the audit events in an outbox: see `AuditOutbox`. */
export const auditOutbox: AuditOutbox = new AuditOutboxImpl();
