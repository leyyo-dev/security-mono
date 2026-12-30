import {
  BaseError,
  catalog,
  defineMethodInterceptor,
  DeveloperError,
  developerWarnings,
  type AnyClass,
  lifecycleExtensions,
  logger,
  type MethodCall,
  registry,
} from '@leyyo/core';
import { auditImpl, type AuditExtra } from './audit.ts';
import type { AuditKind } from './audit-kind.ts';
import type { AuditOutcome } from './audit-outcome.ts';
import { FQN } from './leyyo/namespace.ts';
import type { AuditInput, AuditRecordRef } from './types.ts';

/** What `@Audited` records beside the action. */
export interface AuditedOptions {
  /** What sort of work it is: `export`, `reveal`, `update`. */
  readonly kind?: AuditKind;
  /**
   * Writes the event before the method runs (`started`) and refuses the call when it cannot be
   * written; the end is a second event that names the first. For what cannot be taken back once
   * seen: a secret shown, a file handed out. The method must return a promise.
   */
  readonly before?: boolean;
  /**
   * The records the call is about, from its arguments and, at its end, from what it returned
   * (`undefined` before it ran and when it failed).
   */
  readonly records?: (args: readonly unknown[], result: unknown) => readonly AuditRecordRef[];
  /** The permission it is done by. */
  readonly permission?: string;
}

interface AuditedSettings extends AuditedOptions {
  readonly action: string;
}

const log = logger.named(FQN.of('Audited'));

class AuditedCall {
  private readonly _call: MethodCall<AuditedSettings>;
  private readonly _target: string;

  constructor(call: MethodCall<AuditedSettings>) {
    this._call = call;
    this._target = `${call.cls.name}.${call.member}`;
  }

  /** The method, then its event. */
  run(next: () => unknown): unknown {
    if (!auditImpl.isOn) {
      return next();
    }
    let result: unknown;
    try {
      result = next();
    } catch (e) {
      auditImpl.add(...this._failed(e));
      throw e;
    }
    if (!(result instanceof Promise)) {
      auditImpl.add(...this._ended('succeeded', result));
      return result;
    }
    return this._settle(result);
  }

  /** The event, then the method, then how it ended. */
  async runAfterEvent(next: () => unknown): Promise<unknown> {
    const { action, kind, permission, records } = this._call.options;
    const startedId = await auditImpl.writeNow(
      {
        action,
        outcome: 'started',
        ...(kind === undefined ? {} : { kind }),
        ...(permission === undefined ? {} : { permission }),
        // Not guarded: an event that cannot name its records is not written, so nothing runs.
        ...(records === undefined ? {} : { records: records(this._call.args, undefined) }),
      },
      { target: this._target },
    );
    let result: unknown;
    try {
      result = next();
    } catch (e) {
      await auditImpl.end(...this._failed(e, startedId));
      throw e;
    }
    if (!(result instanceof Promise)) {
      throw new DeveloperError(
        'leyyo.security.audit.not-async',
        `@Audited with before needs a method that returns a promise: ${this._target}`,
        {
          target: this._target,
          hint: 'The event is written first, so the caller gets a promise in any case.',
          fix: `Make ${this._call.member} async.`,
        },
      );
    }
    return this._settle(result, startedId);
  }

  private async _settle(work: Promise<unknown>, startedId?: string): Promise<unknown> {
    let result: unknown;
    try {
      result = await work;
    } catch (e) {
      await auditImpl.end(...this._failed(e, startedId));
      throw e;
    }
    await auditImpl.end(...this._ended('succeeded', result, startedId));
    return result;
  }

  private _failed(e: unknown, startedId?: string): [AuditInput, AuditExtra] {
    const status = e instanceof BaseError ? e.params['$status'] : undefined;
    const isRefused = status === 401 || status === 403 || status === 429;
    if (isRefused) {
      auditImpl.know(e);
    }
    const [input, extra] = this._ended(isRefused ? 'refused' : 'failed', undefined, startedId);
    return [
      input,
      {
        ...extra,
        error: e instanceof Error ? e.name : typeof e,
        ...(isRefused ? { status } : {}),
      },
    ];
  }

  private _ended(
    outcome: AuditOutcome,
    result: unknown,
    startedId?: string,
  ): [AuditInput, AuditExtra] {
    const { action, kind, permission } = this._call.options;
    const records = this._records(result);
    return [
      {
        action,
        outcome,
        ...(kind === undefined ? {} : { kind }),
        ...(permission === undefined ? {} : { permission }),
        ...(records === undefined ? {} : { records }),
      },
      { target: this._target, ...(startedId === undefined ? {} : { startedId }) },
    ];
  }

  /** The records at the end: the work is done, so a function that throws costs only the names. */
  private _records(result: unknown): readonly AuditRecordRef[] | undefined {
    try {
      return this._call.options.records?.(this._call.args, result);
    } catch (e) {
      log.error('the records of an audit event could not be named', e, { target: this._target });
      return undefined;
    }
  }
}

const auditedDef = defineMethodInterceptor<AuditedSettings>({
  fqn: FQN.of('Audited'),
  validate: (options) => {
    auditImpl.checkAction(options.action);
  },
  around: (call, next) => {
    const audited = new AuditedCall(call);
    return call.options.before === true
      ? audited.runAfterEvent(() => next())
      : audited.run(() => next());
  },
});

/**
 * Records every call of a method as an audit event: who, which records, how it ended.
 * `@Audited('order.export', { records: ([id]) => [{ entity: 'shop.Order', id: String(id) }] })`.
 * With `before: true` the event is written first, and the method does not run when it cannot be.
 * @throws {DeveloperError} `leyyo.security.audit.invalid-action` as the class is defined.
 */
export const Audited = auditedDef.factory((action: string, options: AuditedOptions = {}) =>
  auditedDef.decorate({ ...options, action }),
);

// At start, and for the classes of a unit loaded later: somebody must take what `@Audited` records.
lifecycleExtensions.add({
  name: 'leyyo.security.Audited',
  attach: () => {
    const verify = (classes: readonly AnyClass[]): void => {
      const [cls] = classes;
      if (cls === undefined || auditImpl.hasReceiver) {
        return;
      }
      developerWarnings.warn(
        'leyyo.security.audit.unheard',
        `${cls.name} uses @Audited, but nothing takes the audit events`,
        {
          cls: cls.name,
          hint: 'Its events are not recorded, and a method with before: true is refused.',
          fix: 'Attach a receiver at startup: audit.hook({ recorded: (e) => ... }) or audit.hook(transport).',
        },
      );
    };
    verify(registry.classesBy(auditedDef));
    return catalog.onLoaded(({ classes }) => {
      verify(classes.filter((c) => registry.has(c, auditedDef)));
    });
  },
});
