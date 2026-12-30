import { createHash } from 'node:crypto';
import {
  asl,
  auditSignal,
  type AuditSignalEvent,
  BaseError,
  config,
  DeveloperError,
  errorReportHook,
  type ErrorReportEvent,
  type HookAddOptions,
  HookSet,
  type HookTransport,
  systemInfo,
  testResets,
} from '@leyyo/core';
import { caller } from '@leyyo/caller';
import { AuditBuffer } from './audit-buffer.ts';
import { AuditConfig } from './config/audit.config.ts';
import { AuditUnavailableError } from './errors/audit-unavailable.error.ts';
import type { AuditLeyyo, AuditStore } from './internal.types.ts';
import type {
  AuditBy,
  AuditEvent,
  AuditHealth,
  AuditHook,
  AuditInput,
  AuditRecorded,
} from './types.ts';

/** The records an event names at most, so it stays below a broker's message size. */
const MAX_RECORDS = 1_000;
const ACTION = /^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+$/;
/** The statuses of a call its caller may not make. */
const REFUSED = [401, 403, 429];

/** What the packages of leyyo and `@Audited` know beside the input. */
export type AuditExtra = Pick<AuditEvent, 'target' | 'error' | 'status' | 'startedId'>;

/** Writes the audit events of a transaction. */
export interface AuditWriter {
  /** Writes an event beside the change: both are there after the commit, or none. */
  record(input: AuditInput): Promise<void>;
}

/**
 * Records who did what to which record and how it ended, and hands it over one way to the
 * receivers the application attached. Nothing goes through the logger, whose levels and sampling
 * would lose events.
 */
export interface Audit {
  /** Whether somebody takes the events: a hook, or an outbox that keeps them for one. */
  readonly isOn: boolean;
  /** How the events that wait in this process are doing. */
  readonly health: AuditHealth;
  /**
   * Records an event in the background; it never fails or delays the call. Nothing happens while
   * no receiver is attached.
   * @throws {DeveloperError} `leyyo.security.audit.invalid-action` for an action not in dot case.
   */
  record(input: AuditInput): void;
  /**
   * Writes an event now, for work that may only run once it is recorded; answers its id.
   * @throws {AuditUnavailableError} when it could not be written.
   * @throws {DeveloperError} `leyyo.security.audit.no-receiver` without a receiver;
   * `leyyo.security.audit.invalid-action`.
   */
  write(input: AuditInput): Promise<string>;
  /**
   * The writer in a transaction: `await audit.in(tx).record({ action: 'order.approve', records })`.
   * @throws {DeveloperError} `leyyo.security.audit.no-outbox` without `auditOutbox.use()`.
   */
  in(tx: object): AuditWriter;
  /**
   * Attaches a receiver (`AuditHook`), or a transport, which sends the events on `audit.recorded`.
   * From then on refused calls (401, 403, 429), sign-ins, sign-outs and settings changed from the
   * hub are recorded too. Only the application attaches.
   * @throws {DeveloperError} `leyyo.core.pool.attach-in-construction`,
   * `leyyo.core.pool.attach-from-package`.
   */
  hook(hook: AuditHook | HookTransport, options?: HookAddOptions): void;
  /** Hands over everything that waits; a failure is logged and tried again, never thrown. */
  flush(): Promise<void>;
  /** Only for tests: forgets the receivers, the outbox, the events and their numbers. */
  $testReset(): void;
}

class AuditImpl implements Audit {
  private readonly _hooks = new HookSet<AuditHook>('audit', '@leyyo/security-audit');
  private _buffer = this._newBuffer();
  private _store: AuditStore | undefined;
  private _run: string | undefined;
  /** The errors `@Audited` recorded already: the refusal of the call is the same event. */
  private _known = new WeakSet();
  private _unlisten: (() => void)[] = [];

  /**
   * For the packages of leyyo.
   * @internal
   */
  readonly $leyyo: AuditLeyyo = {
    useStore: (store) => {
      this._store = store;
      this._listen();
    },
    wrap: (events) => this._wrap(events),
    deliver: async (recorded) => {
      if (this._hooks.isEmpty) {
        // The outbox keeps it until a receiver is attached.
        throw new AuditUnavailableError('No receiver of the audit events is attached');
      }
      await this._hooks.$leyyo.deliver('recorded', () => recorded);
    },
  };

  get isOn(): boolean {
    return this._store !== undefined || !this._hooks.isEmpty;
  }

  get health(): AuditHealth {
    return this._buffer.health;
  }

  record(input: AuditInput): void {
    this.add(input, {});
  }

  write(input: AuditInput): Promise<string> {
    return this.writeNow(input, {});
  }

  in(tx: object): AuditWriter {
    const store = this._store;
    if (store === undefined) {
      throw new DeveloperError(
        'leyyo.security.audit.no-outbox',
        'An audit event in a transaction needs an outbox',
        {
          hint: 'Only an outbox writes the event and the change in one transaction.',
          fix: "Attach an outbox and call auditOutbox.use() of '@leyyo/security-audit/outbox' at startup, or use audit.record(...) after the commit.",
        },
      );
    }
    return {
      record: async (input) => {
        await store(this._event(input, {}), tx);
      },
    };
  }

  hook(hook: AuditHook | HookTransport, options?: HookAddOptions): void {
    this._hooks.add(hook, options);
    this._listen();
  }

  flush(): Promise<void> {
    return this._buffer.flush();
  }

  /** Whether a hook is attached; an outbox alone only keeps the events. */
  get hasReceiver(): boolean {
    return !this._hooks.isEmpty;
  }

  /**
   * @throws {DeveloperError} `leyyo.security.audit.invalid-action`.
   */
  checkAction(action: string): void {
    if (!ACTION.test(action)) {
      throw new DeveloperError(
        'leyyo.security.audit.invalid-action',
        `The action of an audit event must be in dot case: ${action}`,
        { action, fix: "Name what was done, 'order.export' or 'secret.reveal'." },
      );
    }
  }

  /** `record` with what `@Audited` knows beside the input. */
  add(input: AuditInput, extra: AuditExtra): void {
    const event = this._event(input, extra);
    if (this.isOn) {
      this._buffer.add(event);
    }
  }

  /** `write` with what `@Audited` knows beside the input. */
  async writeNow(input: AuditInput, extra: AuditExtra): Promise<string> {
    const event = this._event(input, extra);
    if (!this.isOn) {
      throw new DeveloperError(
        'leyyo.security.audit.no-receiver',
        `${event.action} must be recorded before it runs, and nothing takes the audit events`,
        {
          action: event.action,
          hint: 'The work is refused, as nobody would know of it.',
          fix: 'Attach a receiver at startup: audit.hook({ recorded: (e) => ... }) or audit.hook(transport).',
        },
      );
    }
    try {
      await (this._store === undefined
        ? this.$leyyo.deliver(this._wrap([event]))
        : this._store(event, undefined));
    } catch (e) {
      throw new AuditUnavailableError('The audit event could not be written', {
        action: event.action,
        cause: e,
      });
    }
    return event.id;
  }

  /**
   * Records what `@Audited` saw at the end: in the outbox when there is one, else (or when it fails,
   * as the work is done already) in the background.
   */
  async end(input: AuditInput, extra: AuditExtra): Promise<void> {
    if (this._store === undefined) {
      this.add(input, extra);
      return;
    }
    const event = this._event(input, extra);
    try {
      await this._store(event, undefined);
    } catch {
      this._buffer.add(event);
    }
  }

  /** Marks an error as recorded, so the refusal of its call is no second event. */
  know(error: unknown): void {
    if (typeof error === 'object' && error !== null) {
      this._known.add(error);
    }
  }

  close(): Promise<void> {
    return this._buffer.close();
  }

  $testReset(): void {
    this._hooks.$testReset();
    for (const unlisten of this._unlisten.splice(0)) {
      unlisten();
    }
    this._store = undefined;
    this._run = undefined;
    this._known = new WeakSet();
    this._buffer.stop();
    this._buffer = this._newBuffer();
  }

  private _newBuffer(): AuditBuffer {
    return new AuditBuffer(
      (events, lost) => {
        const recorded = this._wrap(events);
        return this.$leyyo.deliver(lost === 0 ? recorded : { ...recorded, lost });
      },
      () => this._settings().maxWaiting,
    );
  }

  /** The settings; before the config is loaded, their defaults: an event never fails for them. */
  private _settings(): AuditConfig {
    return config.isLoaded ? config.get(AuditConfig) : new AuditConfig();
  }

  private _listen(): void {
    if (this._unlisten.length > 0) {
      return;
    }
    const name = 'leyyo.security.Audit';
    this._unlisten.push(
      errorReportHook.listen({
        name,
        report: (e) => {
          this._refused(e);
        },
        flush: () => this.flush(),
      }),
      auditSignal.listen({
        name,
        report: (e) => {
          this._signalled(e);
        },
      }),
    );
  }

  /** Records what a package of leyyo told: a sign-in, a sign-out, a setting changed from the hub. */
  private _signalled(signal: AuditSignalEvent): void {
    const { user, target, error, ...input } = signal;
    if (error === undefined) {
      this._buffer.add(this._signalEvent({ ...input, outcome: 'succeeded' }, { target }, user));
      return;
    }
    // The refusal of the call that ends with it is no second event.
    this.know(error);
    const status = error instanceof BaseError ? error.params['$status'] : undefined;
    const isRefused = typeof status === 'number' && REFUSED.includes(status);
    const event = this._signalEvent(
      { ...input, outcome: isRefused ? 'refused' : 'failed' },
      {
        target,
        error: error instanceof Error ? error.name : 'unknown',
        ...(isRefused ? { status } : {}),
      },
      user,
    );
    if (isRefused) {
      // Whoever guesses passwords cannot push the other events out.
      this._fold(event);
    } else {
      this._buffer.add(event);
    }
  }

  private _signalEvent(
    input: AuditInput,
    { target, ...extra }: Omit<AuditExtra, 'target'> & { readonly target: string | undefined },
    user: string | undefined,
  ): AuditEvent {
    const event = this._event(input, { ...extra, ...(target === undefined ? {} : { target }) });
    return user === undefined ? event : { ...event, by: { ...event.by, user } };
  }

  /** Keeps a refusal; equal ones become one event with a count. */
  private _fold(event: AuditEvent): void {
    const { action, status, error, target, address } = event;
    const common = [action, status, error, target];
    const { user, actor, client } = event.by;
    this._buffer.refuse(
      event,
      JSON.stringify([...common, user, actor, client, address]),
      JSON.stringify(common),
    );
  }

  /** Records a call that was refused, equal ones as one event with a count. */
  private _refused(report: ErrorReportEvent): void {
    const { status, error, target } = report;
    if (report.source !== 'call' || !REFUSED.includes(status)) {
      return;
    }
    if (typeof error === 'object' && error !== null && this._known.has(error)) {
      return;
    }
    const shown = report.answered ?? error;
    const name = shown instanceof Error ? shown.name : undefined;
    const event = this._event(
      { action: 'access.refuse', kind: 'access', outcome: 'refused' },
      {
        status,
        ...(target === undefined ? {} : { target }),
        ...(name === undefined ? {} : { error: name }),
      },
    );
    this._fold(event);
  }

  private _event(input: AuditInput, extra: AuditExtra): AuditEvent {
    this.checkAction(input.action);
    const { records, ...given } = input;
    const address = this._settings().address ? caller.ip : undefined;
    const { correlationId, kind } = asl;
    return {
      id: crypto.randomUUID(),
      ...given,
      outcome: input.outcome ?? 'succeeded',
      at: new Date().toISOString(),
      by: this._by(),
      ...(records === undefined ? {} : { records: records.slice(0, MAX_RECORDS) }),
      ...(records === undefined || records.length <= MAX_RECORDS
        ? {}
        : { recordCount: records.length }),
      ...extra,
      ...(address === undefined ? {} : { address }),
      ...(kind === undefined ? {} : { context: kind }),
      ...(correlationId === undefined ? {} : { correlationId }),
    };
  }

  private _by(): AuditBy {
    const { userId, actorId, clientId, tenantId, sessionId } = caller;
    return {
      ...(userId === undefined ? {} : { user: userId }),
      ...(actorId === undefined ? {} : { actor: actorId }),
      ...(clientId === undefined ? {} : { client: clientId }),
      ...(tenantId === undefined ? {} : { tenant: tenantId }),
      ...(sessionId === undefined ? {} : { session: this._digest(sessionId) }),
    };
  }

  /** Whoever has the id of a cookie session is its user, so an event tells only a digest of it. */
  private _digest(sessionId: string): string {
    return createHash('sha256').update(sessionId).digest('base64url').slice(0, 22);
  }

  private _wrap(events: readonly AuditEvent[]): AuditRecorded {
    // Made at the first use: an isolate host has no random values while a module loads.
    this._run ??= crypto.randomUUID();
    return {
      service: systemInfo.serviceName ?? 'unknown',
      pod: systemInfo.hostname ?? systemInfo.instance,
      run: this._run,
      events,
    };
  }
}

/** @internal */
export const auditImpl = new AuditImpl();

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.security.audit', () => {
  auditImpl.$testReset();
});
