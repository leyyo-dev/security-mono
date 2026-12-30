import { metricFactory, testResets, type MetricCounter } from '@leyyo/core';

/**
 * The Prometheus metrics of the audit events, created through `metricFactory` of `@leyyo/core` at
 * their first use. No user, id or action in a label.
 * @internal
 */
class AuditMetrics {
  private _written: MetricCounter | undefined;
  private _failed: MetricCounter | undefined;
  private _lost: MetricCounter | undefined;

  /** Counts events a receiver took; 0 makes the series exist. */
  written(count: number): void {
    this._written ??= metricFactory.createCounter({
      name: 'audit_events_written_total',
      help: 'Audit events the receivers took',
      labelNames: [],
    });
    this._written.inc({}, count);
  }

  /** Counts a try to hand events over that failed. */
  failed(count: number): void {
    this._failed ??= metricFactory.createCounter({
      name: 'audit_events_write_failures_total',
      help: 'Tries to hand over audit events that failed; they are tried again',
      labelNames: [],
    });
    this._failed.inc({}, count);
  }

  /** Counts events that are lost for good. */
  lost(count: number): void {
    this._lost ??= metricFactory.createCounter({
      name: 'audit_events_lost_total',
      help: 'Audit events dropped: too many waited, or the process stopped',
      labelNames: [],
    });
    this._lost.inc({}, count);
  }

  /** Only for tests: forgets the metrics, so they are created again at their next use. */
  $testReset(): void {
    this._written = undefined;
    this._failed = undefined;
    this._lost = undefined;
  }
}

/** @internal */
export const auditMetrics = new AuditMetrics();

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.security.audit-metrics', () => {
  auditMetrics.$testReset();
});
