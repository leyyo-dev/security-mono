import { Injectable, OnDrain, OnShutdown } from '@leyyo/core';
import { auditImpl } from './audit.ts';

/**
 * Hands over the audit events that still wait when the application drains, and those of the last
 * calls at shutdown. Joins the application when the package is imported. Never call it yourself.
 */
@Injectable()
export class AuditHost {
  /** Hands over the events of the calls so far. */
  @OnDrain()
  async drain(): Promise<void> {
    await auditImpl.flush();
  }

  /** Hands over the events of the calls the drain waited for; what nobody takes is lost, and told. */
  @OnShutdown()
  async close(): Promise<void> {
    await auditImpl.close();
  }
}
