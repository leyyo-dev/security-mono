import { AsyncLocalStorage } from 'node:async_hooks';
import { backgroundWork, isolateBackgroundWorkHost, logger, type StopWork } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';
import { auditMetrics } from './metrics.ts';
import type { AuditEvent, AuditHealth } from './types.ts';

/** How long an event waits for others before they are handed over together. */
const FLUSH_MS = 1_000;
/** The wait before the next try after one that failed. */
const RETRY_MS = 5_000;
/** So many waiting events are handed over at once. */
const FLUSH_EVENTS = 500;
/** The events and record ids one batch holds at most, so it stays below a broker's message size. */
const BATCH_SIZE = 5_000;
/** The different refusals counted at a time; past it a refusal is counted without its caller. */
const MAX_REFUSALS = 1_000;

const log = logger.named(FQN.of('Audit'));

/** Runs outside every call: handing over never joins the transaction or the tenant of one. */
const detached = AsyncLocalStorage.snapshot();

interface Refusal {
  readonly event: AuditEvent;
  count: number;
  lastAt: string;
}

/** An event as it waits: its number is given when it is taken in. */
type Unnumbered = Omit<AuditEvent, 'sequence'>;

/**
 * The events that wait in the process. Refusals wait apart, equal ones as one with a count, so a
 * flood of them neither fills the memory nor pushes out what people did.
 * @internal
 */
export class AuditBuffer {
  private readonly _deliver: (events: readonly AuditEvent[], lost: number) => Promise<void>;
  private readonly _maxWaiting: () => number;
  private _events: AuditEvent[] = [];
  private _refusals = new Map<string, Refusal>();
  /** The batch that failed: sent again as it was, so a receiver knows its events by their ids. */
  private _batch: readonly AuditEvent[] | undefined;
  private _sequence = 0;
  private _failedWrites = 0;
  private _lost = 0;
  /** The lost events a receiver was told of. */
  private _toldLost = 0;
  /** The lost events that were logged. */
  private _loggedLost = 0;
  private _isFailing = false;
  private _lastWrittenAt: string | undefined;
  private _stop: StopWork | undefined;
  private _running: Promise<void> | undefined;

  constructor(
    deliver: (events: readonly AuditEvent[], lost: number) => Promise<void>,
    maxWaiting: () => number,
  ) {
    this._deliver = deliver;
    this._maxWaiting = maxWaiting;
  }

  /**
   *
   */
  get health(): AuditHealth {
    return {
      waiting: this._events.length + this._refusals.size + (this._batch?.length ?? 0),
      failedWrites: this._failedWrites,
      lost: this._lost,
      isFailing: this._isFailing,
      ...(this._lastWrittenAt === undefined ? {} : { lastWrittenAt: this._lastWrittenAt }),
    };
  }

  /** Keeps an event for the next batch. */
  add(event: Unnumbered): void {
    this._events.push(this._numbered(event));
    const over = this._events.length - Math.max(1, this._maxWaiting());
    if (over > 0) {
      this._events.splice(0, over);
      this._drop(over);
    }
    this._wake();
  }

  /** Counts a refusal; `key` is what makes two of them equal, `common` the key without the caller. */
  refuse(event: Unnumbered, key: string, common: string): void {
    const isFull = this._refusals.size >= MAX_REFUSALS && !this._refusals.has(key);
    const found = this._refusals.get(isFull ? common : key);
    if (found !== undefined) {
      found.count++;
      found.lastAt = event.at;
      return;
    }
    this._refusals.set(isFull ? common : key, {
      event: isFull ? this._withoutCaller(event) : event,
      count: 1,
      lastAt: event.at,
    });
    this._wake();
  }

  /** Hands over everything that waits; a failure is logged and tried again, never thrown. */
  async flush(): Promise<void> {
    // A run that goes on may have taken only a part of what waits now.
    while (this._running !== undefined) {
      await this._running;
    }
    this._stop?.();
    this._stop = undefined;
    if (this.health.waiting === 0) {
      return;
    }
    this._running = detached(() => this._write()).finally(() => {
      this._running = undefined;
    });
    await this._running;
  }

  /** Hands over everything for the last time; what no receiver takes is lost, and told. */
  async close(): Promise<void> {
    await this.flush();
    this._stop?.();
    this._stop = undefined;
    const { waiting } = this.health;
    this._events = [];
    this._refusals = new Map();
    this._batch = undefined;
    if (waiting > 0) {
      this._drop(waiting);
      this._logLost();
    }
  }

  /** Only for tests: plans nothing more. */
  stop(): void {
    this._stop?.();
    this._stop = undefined;
  }

  /** A refusal that stands for many callers names none of them. */
  private _withoutCaller(event: Unnumbered): Unnumbered {
    const shared: { -readonly [K in keyof Unnumbered]: Unnumbered[K] } = { ...event, by: {} };
    delete shared.address;
    delete shared.correlationId;
    return shared;
  }

  private _wake(): void {
    if (backgroundWork.host === isolateBackgroundWorkHost) {
      // Nothing runs between two calls there: the platform keeps the work of this call going.
      backgroundWork.defer(this.flush());
    } else if (
      this._events.length >= FLUSH_EVENTS &&
      this._running === undefined &&
      !this._isFailing
    ) {
      backgroundWork.defer(this.flush());
    } else {
      this._plan(FLUSH_MS);
    }
  }

  private _plan(delayMs: number): void {
    this._stop ??= detached(() =>
      backgroundWork.retryLater(
        'leyyo.security.Audit.flush',
        delayMs,
        () => {
          this._stop = undefined;
          return this.flush();
        },
        { isPending: true },
      ),
    );
  }

  private async _write(): Promise<void> {
    this._freeze();
    for (;;) {
      this._batch ??= this._take();
      const batch = this._batch;
      if (batch === undefined) {
        return;
      }
      const lost = this._lost;
      try {
        await this._deliver(batch, lost - this._toldLost);
      } catch (e) {
        this._failedWrites++;
        this._isFailing = true;
        auditMetrics.failed(1);
        log.error('the audit events could not be handed over; they are tried again', e, {
          events: batch.length,
        });
        this._logLost();
        this._plan(RETRY_MS);
        return;
      }
      this._batch = undefined;
      this._toldLost = lost;
      this._isFailing = false;
      this._lastWrittenAt = new Date().toISOString();
      auditMetrics.written(batch.length);
      this._logLost();
    }
  }

  /**
   * Makes events of the counted refusals. While a batch waits to be sent again they stay counted:
   * so an outage under attack keeps them few.
   */
  private _freeze(): void {
    if (this._batch !== undefined) {
      return;
    }
    const refusals = this._refusals;
    this._refusals = new Map();
    for (const { event, count, lastAt } of refusals.values()) {
      this._events.push(this._numbered(count === 1 ? event : { ...event, count, lastAt }));
    }
  }

  /** The next events up to `BATCH_SIZE`; an event is never split. */
  private _take(): readonly AuditEvent[] | undefined {
    let size = 0;
    let length = 0;
    for (const event of this._events) {
      size += 1 + (event.records?.length ?? 0);
      if (length > 0 && size > BATCH_SIZE) {
        break;
      }
      length++;
    }
    return length === 0 ? undefined : this._events.splice(0, length);
  }

  private _numbered(event: Unnumbered): AuditEvent {
    return { ...event, sequence: ++this._sequence };
  }

  private _drop(count: number): void {
    this._lost += count;
    auditMetrics.lost(count);
    if (this._loggedLost === 0) {
      // The first loss is told at once, the later ones with the next try: never one line per event.
      this._logLost();
    }
  }

  private _logLost(): void {
    if (this._lost > this._loggedLost) {
      log.error('audit events are lost: no receiver took them in time', undefined, {
        lost: this._lost - this._loggedLost,
        lostSinceStart: this._lost,
      });
      this._loggedLost = this._lost;
    }
  }
}
