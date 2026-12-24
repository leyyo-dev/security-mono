import {
  builtin,
  catalog,
  defineCheck,
  DeveloperError,
  lifecycleExtensions,
  registry,
  testResets,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import { securityMiddleware } from './stereotypes.ts';
import type { PermissionScope } from './permission-evaluation.ts';
import { Authenticate, FORBIDDEN, LoadPermissions, SECURED_CONTEXTS } from './security.ts';
import { GateClosedError } from './errors/gate-closed.error.ts';
import { securityArea } from './security-area.ts';

/**
 * What a gate is asked about: the call (`scope`) and, when an evaluator asks for a grant, the
 * action and the resource of the grant; both `undefined` for a gate of an endpoint (`@Gate`).
 */
export interface GateQuestion {
  readonly gate: string;
  readonly action: string | undefined;
  readonly resource: string | undefined;
  readonly scope: PermissionScope;
}

/**
 * A named condition of the call (work hours, a recent MFA, a second approver, ...): only `true`
 * lets it pass. Synchronous, like the permission evaluator that runs it: what it needs from outside
 * is loaded into the call before (an enricher, `@LoadPermissions`). An `async` check is a developer
 * error (`leyyo.security.gate.async`): its promise would read as a pass.
 */
export type GateCheck = (question: GateQuestion) => boolean;

/** The named gates of the process. */
export interface Gates {
  /**
   * Adds a gate by its name, once at startup; `@GateHandler` adds the methods of injectables.
   * @throws {DeveloperError} `leyyo.security.gate.no-name`, `leyyo.security.gate.gate-set` when
   * the name is taken, `leyyo.security.gate.async` for an `async` check.
   */
  register(name: string, check: GateCheck): void;
  /** Whether a gate has the name. */
  has(name: string): boolean;
  /** The names of the gates, sorted (an IAM publishes them with the app's catalog). */
  names(): readonly string[];
  /**
   * Whether every gate passes: the gates of an endpoint, or the gates a grant carries (an
   * evaluator calls it for each allowing grant). An empty list passes; a gate passes only when its
   * check answers `true`.
   * @throws {DeveloperError} `leyyo.security.gate.unknown` for a name without a gate,
   * `leyyo.security.gate.async` for a check that answered a promise.
   */
  passes(
    names: readonly string[],
    scope: PermissionScope,
    action?: string,
    resource?: string,
  ): boolean;
  /**
   * Checks the names of every `@Gate` of the registry, at start (a lifecycle extension calls it
   * after attaching the `@GateHandler` methods); with `classes`, those of the classes only (a unit
   * loaded after the start, `catalog.onLoaded`).
   * @throws {DeveloperError} `leyyo.security.gate.unknown`.
   */
  verify(classes?: readonly AnyClass[]): void;
  /** Forgets the gates. Only for tests. */
  $testReset(): void;
}

class GatesImpl implements Gates {
  private readonly _checks = new Map<string, GateCheck>();

  constructor() {
    testResets.register('leyyo.security.gates', () => {
      this.$testReset();
    });
  }

  register(name: string, check: GateCheck): void {
    if (name.trim() === '') {
      throw noName('gates.register');
    }
    refuseAsync(name, check);
    if (this._checks.has(name)) {
      throw new DeveloperError(
        'leyyo.security.gate.gate-set',
        `The gate ${name} is registered already`,
        {
          gate: name,
          hint: 'One name stands for one condition, so a grant and an endpoint mean the same check.',
          fix: `Register ${name} once: keep one @GateHandler('${name}') or one gates.register('${name}', ...).`,
        },
      );
    }
    this._checks.set(name, check);
  }

  has(name: string): boolean {
    return this._find(name) !== undefined;
  }

  names(): readonly string[] {
    return [...new Set([...this._checks.keys(), ...Object.keys(this._provided())])].sort();
  }

  passes(
    names: readonly string[],
    scope: PermissionScope,
    action?: string,
    resource?: string,
  ): boolean {
    return names.every((gate) => this._pass(gate, { gate, action, resource, scope }));
  }

  /** The first gate of the list that refuses, or `undefined` when all pass. */
  closed(names: readonly string[], scope: PermissionScope): string | undefined {
    return names.find(
      (gate) => !this._pass(gate, { gate, action: undefined, resource: undefined, scope }),
    );
  }

  verify(classes?: readonly AnyClass[]): void {
    const security = securityArea.find();
    // The gates themselves were checked at start; a loaded unit only names them.
    for (const name of classes === undefined ? Object.keys(this._provided()) : []) {
      if (this._checks.has(name)) {
        throw new DeveloperError(
          'leyyo.security.gate.gate-set',
          `The gate ${name} is given by the security provider and registered too`,
          {
            gate: name,
            provider: security?.label,
            hint: 'One name stands for one condition, so a grant and an endpoint mean the same check.',
            fix: `Keep the gate of the provider, or give yours another name than ${name}.`,
          },
        );
      }
    }
    for (const cls of securityArea.classesOf(gateDef, classes)) {
      for (const entry of registry.decoratorsOf(cls, { def: gateDef })) {
        for (const name of entry.options as readonly string[]) {
          this._get(name, cls.name);
        }
      }
    }
  }

  /** Removes a gate of a `@GateHandler` when the lifecycle stops. */
  remove(name: string): void {
    this._checks.delete(name);
  }

  $testReset(): void {
    this._checks.clear();
  }

  /** Asks a gate; only `true` passes, a promise is a developer error (it would read as a pass). */
  private _pass(name: string, question: GateQuestion): boolean {
    const answer: unknown = this._get(name)(question);
    if (typeof (answer as { then?: unknown } | null)?.then === 'function') {
      // Settle it, so its rejection is not left unhandled.
      (answer as Promise<unknown>).then(
        () => undefined,
        () => undefined,
      );
      throw asyncGate(name);
    }
    return answer === true;
  }

  /** The gates of the attached security provider. */
  private _provided(): Readonly<Record<string, GateCheck>> {
    return securityArea.find()?.gates() ?? {};
  }

  private _find(name: string): GateCheck | undefined {
    // Own keys only: a name from a grant (`constructor`) never reaches Object.prototype.
    const provided = this._provided();
    return this._checks.get(name) ?? (Object.hasOwn(provided, name) ? provided[name] : undefined);
  }

  private _get(name: string, where?: string): GateCheck {
    const check = this._find(name);
    if (check === undefined) {
      throw new DeveloperError('leyyo.security.gate.unknown', `No gate is named ${name}`, {
        gate: name,
        ...(where === undefined ? {} : { where }),
        known: this.names(),
        hint: 'A gate named by an endpoint or carried by a grant must be registered, or nobody could pass it.',
        fix: `Add the gate: @GateHandler('${name}') on a method of an injectable, gates.register('${name}', (q) => ...) at startup, or gates() of the security provider.`,
      });
    }
    return check;
  }
}

/** Refuses an `async` check where it is registered, before any call reads its promise as a pass. */
function refuseAsync(name: string, check: unknown): void {
  if (typeof check === 'function' && check.constructor.name === 'AsyncFunction') {
    throw asyncGate(name);
  }
}

function asyncGate(name: string): DeveloperError {
  return new DeveloperError('leyyo.security.gate.async', `The gate ${name} is async`, {
    gate: name,
    hint: 'A gate is synchronous: a promise is not true, and an async check that waits for a database would hold every call.',
    fix: `Load what ${name} needs into the call before the gates run (an enricher or @LoadPermissions), and make the check return a boolean.`,
  });
}

function noName(where: string): DeveloperError {
  return new DeveloperError('leyyo.security.gate.no-name', `${where} needs a gate name`, {
    hint: 'A gate is found by its name, by endpoints and by the grants that carry it.',
    fix: "Name the gate: @GateHandler('work-hours'), @Gate('work-hours').",
  });
}

const gatesImpl = new GatesImpl();

/** The named gates of the process. */
export const gates: Gates = gatesImpl;

const gateDef = builtin('leyyo.security.Gate', () =>
  securityMiddleware(
    defineCheck<readonly string[]>({
      fqn: 'leyyo.security.Gate',
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      repeat: 'multiple',
      // A gate may read the claims and what IAM granted.
      after: [Authenticate, LoadPermissions],
      failure: FORBIDDEN,
      validate: (names) => {
        if (names.length === 0 || names.some((n) => n.trim() === '')) {
          throw noName('@Gate');
        }
      },
      callback: (ctx: HandlerContext, names: readonly string[]) => {
        const closed = gatesImpl.closed(names, ctx);
        if (closed !== undefined) {
          throw new GateClosedError({ gate: closed });
        }
        return true;
      },
    }),
  ),
);

/**
 * Runs gates on an endpoint, all of which must pass (`@Gate('work-hours', 'mfa-recent')`);
 * `GateClosedError` (403) with the first that refuses. An unknown name fails at start.
 */
export const Gate = gateDef.factory((...names: string[]) => gateDef.decorate(names));

const gateHandlerDef = builtin('leyyo.security.GateHandler', () =>
  registry.define<string, 'method'>({
    fqn: 'leyyo.security.GateHandler',
    targets: ['method'],
    repeat: 'multiple',
    requiresClass: [registry.get('leyyo.core.Injectable')],
    tags: ['security'],
    validate: (name) => {
      if (name.trim() === '') {
        throw noName('@GateHandler');
      }
    },
    onDecorate(_name, context) {
      if (context.kind === 'method' && (context.private || context.static)) {
        throw new DeveloperError(
          'leyyo.security.gate.invalid-handler',
          `@GateHandler must be on a public instance method: ${String(context.name)}`,
          {
            member: String(context.name),
            hint: 'The lifecycle registers the method of the instance the container creates.',
            fix: `Make ${String(context.name)} a public instance method: drop static and the # of a private name.`,
          },
        );
      }
    },
  }),
);

/**
 * Registers a method of an injectable as a named gate, at start, or when the unit of its class
 * loads after the start:
 * `@GateHandler('work-hours') workHours(q: GateQuestion): boolean { ... }`.
 */
export const GateHandler = gateHandlerDef.factory((name: string) => gateHandlerDef.decorate(name));

function handlersOf(cls: AnyClass): { member: string; name: string }[] {
  return registry
    .decoratorsOf(cls, { def: gateHandlerDef })
    .flatMap((e) =>
      e.member === undefined ? [] : [{ member: e.member, name: e.options as string }],
    );
}

// At start: the `@GateHandler` methods become gates, then every `@Gate` must name a known one.
lifecycleExtensions.add({
  name: 'leyyo.security.GateHandler',
  attach: (container) => {
    const added: string[] = [];
    for (const cls of container.order([...container.classesBy(gateHandlerDef)])) {
      const instance = container.get(cls) as Record<string, unknown>;
      for (const { member, name } of handlersOf(cls)) {
        const method = instance[member];
        if (typeof method === 'function') {
          refuseAsync(name, method);
          gates.register(name, (q) => (method as GateCheck).call(instance, q));
          added.push(name);
        }
      }
    }
    gates.verify();
    // The `@GateHandler` methods of a unit loaded after the start become gates too (security-217),
    // then a `@Gate` of the unit names a known gate, or the load fails and its gates leave again.
    const stop = catalog.onLoaded(({ classes, container: into }) => {
      const late: string[] = [];
      try {
        for (const cls of classes) {
          for (const { member, name } of handlersOf(cls)) {
            const method = (cls.prototype as Record<string, unknown>)[member];
            if (typeof method !== 'function') {
              continue;
            }
            refuseAsync(name, method);
            // The unit's classes are not made before its load ends: the instance comes with the
            // gate's first question.
            gates.register(name, (q) => {
              const instance = into.get(cls) as Record<string, unknown>;
              return (instance[member] as GateCheck).call(instance, q);
            });
            late.push(name);
          }
        }
        gates.verify(classes);
      } catch (e) {
        for (const name of late) {
          gatesImpl.remove(name);
        }
        throw e;
      }
      added.push(...late);
    });
    return () => {
      stop();
      for (const name of added) {
        gatesImpl.remove(name);
      }
    };
  },
});
