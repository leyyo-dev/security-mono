import {
  callEndpointTool,
  catalog,
  type CallEndpointInput,
  hub,
  lifecycleExtensions,
  middlewareChains,
  registry,
  systemInfo,
  testResets,
  type AnyClass,
} from '@leyyo/core';
import type { AccessCheckKind } from './access-check-kind.ts';
import type { FieldAccessRule } from './field-access.ts';
import { FieldOperationItems, type FieldOperation } from './field-operation.ts';
import { Gate, gates } from './gates.ts';
import { permissionEvaluation, resourceOf } from './permission-evaluation.ts';
import {
  DenyGroup,
  DenyPermission,
  DenyRole,
  HasGroup,
  HasPermission,
  HasRole,
  RequireScope,
  SECURED_CONTEXTS,
} from './security.ts';

/** A handler that a check stands in front of. */
export interface AccessEndpoint {
  /** The class and the method: `OrderController.confirm`. */
  readonly handler: string;
  /** The context it runs in: `http`, `ws`, `grpc`, `event`, ... */
  readonly context: string;
  /** The HTTP method, when it is a mounted route. */
  readonly method?: string;
  /** The path of the route, context path included. */
  readonly target?: string;
}

/** A field that a check opens or closes (`@CanView`, `@DenyUpdate`, ...). */
export interface AccessField {
  /** The class and the field: `Employee.salary`. */
  readonly field: string;
  readonly operation: FieldOperation;
}

/** One thing the application asks of its callers, with every place that asks it. */
export interface AccessCheck {
  readonly kind: AccessCheckKind;
  /** The permission (the action), role, group, scope or gate. */
  readonly name: string;
  /** The resource of a permission: `@Resource` of the class, or the project of a `this:` one. */
  readonly resource?: string;
  /** Set when holding it refuses the caller (`@DenyPermission`, `@DenyView`, ...). */
  readonly isDenied?: true;
  readonly endpoints: readonly AccessEndpoint[];
  readonly fields: readonly AccessField[];
}

/** A check that no decorator says: one asked in code. */
export type AccessCheckInput = Pick<AccessCheck, 'kind' | 'name' | 'resource'>;

/**
 * What the application checks: the permissions, roles, groups, scopes and gates of its handlers and
 * fields, so an administrator picks one from a list instead of typing its name. With a transport on
 * the hub of `@leyyo/core` it goes up as `security.declared` when the service starts, and again
 * after a lazy class was loaded.
 */
export interface AccessCatalog {
  /**
   * The checks of the classes loaded now, sorted; read from the decorators at every call. Of a
   * handler it is what really runs: with the checks of its class and of `pipeline.use`, without
   * those `@Public` drops.
   */
  list(): readonly AccessCheck[];
  /**
   * The lazy classes not loaded in this process, by FQN: their checks are not in the list yet. An
   * isolated one is never loaded here.
   */
  unread(): readonly string[];
  /**
   * Adds a check that is asked in code (`permissionCheck.has('approve', 'order')`), which no
   * decorator shows. Adding it twice is one.
   */
  add(check: AccessCheckInput): void;
  /** Forgets the added checks. Only for tests. */
  $testReset(): void;
}

/** What goes up as `security.declared`. */
export interface AccessDeclaration {
  readonly service?: string;
  readonly checks: readonly AccessCheck[];
  /** The gates the service has, also those no `@Gate` names: a grant may carry them. */
  readonly gates: readonly string[];
  /** `AccessCatalog.unread`. */
  readonly unread: readonly string[];
}

/** A check while its places are collected. */
interface Collected extends AccessCheckInput {
  readonly isDenied: boolean;
  readonly endpoints: Map<string, AccessEndpoint>;
  readonly fields: Map<string, AccessField>;
}

const RULES = [
  { def: registry.get(HasPermission), kind: 'permission', isDenied: false },
  { def: registry.get(DenyPermission), kind: 'permission', isDenied: true },
  { def: registry.get(HasRole), kind: 'role', isDenied: false },
  { def: registry.get(DenyRole), kind: 'role', isDenied: true },
  { def: registry.get(HasGroup), kind: 'group', isDenied: false },
  { def: registry.get(DenyGroup), kind: 'group', isDenied: true },
  { def: registry.get(RequireScope), kind: 'scope', isDenied: false },
  { def: registry.get(Gate), kind: 'gate', isDenied: false },
] as const;

/** The field rules by the FQN of their decorator. */
const FIELD_RULES = FieldOperationItems.flatMap((operation) => {
  const name = `${operation.charAt(0).toUpperCase()}${operation.slice(1)}`;
  return [
    { fqn: `leyyo.security.Can${name}`, operation, isDenied: false },
    { fqn: `leyyo.security.Deny${name}`, operation, isDenied: true },
  ];
});

/** A permission of the project group of the service (`permissionEvaluation`). */
const THIS = 'this:';

/** The classes of a unit are declared together, not one by one. */
const REDECLARE_MS = 1_000;

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

class AccessCatalogImpl implements AccessCatalog {
  private readonly _added = new Map<string, AccessCheckInput>();

  list(): readonly AccessCheck[] {
    const found = new Map<string, Collected>();
    this._readHandlers(found);
    this._readFields(found);
    for (const check of this._added.values()) {
      this._collect(found, check, false);
    }
    return [...found]
      .sort(([a], [b]) => byText(a, b))
      .map(([, c]) => ({
        kind: c.kind,
        name: c.name,
        ...(c.resource === undefined ? {} : { resource: c.resource }),
        ...(c.isDenied ? { isDenied: true as const } : {}),
        endpoints: [...c.endpoints].sort(([a], [b]) => byText(a, b)).map(([, e]) => e),
        fields: [...c.fields].sort(([a], [b]) => byText(a, b)).map(([, f]) => f),
      }));
  }

  unread(): readonly string[] {
    return catalog.$leyyo
      .records()
      .map((r) => r.fqn)
      .filter((fqn) => catalog.$leyyo.recordUnitOf(fqn)?.state !== 'ready')
      .sort();
  }

  add(check: AccessCheckInput): void {
    this._added.set(this._keyOf(check, false), check);
  }

  /** What the service tells the hub; nothing when it checks nothing. */
  declaration(): AccessDeclaration | undefined {
    const checks = this.list();
    const names = gates.names();
    const unread = this.unread();
    return checks.length + names.length + unread.length === 0
      ? undefined
      : {
          ...(systemInfo.serviceName === undefined ? {} : { service: systemInfo.serviceName }),
          checks,
          gates: names,
          unread,
        };
  }

  $testReset(): void {
    this._added.clear();
  }

  /** The checks in the chain of every handler, as the handler runs them. */
  private _readHandlers(found: Map<string, Collected>): void {
    const routes = this._routes();
    for (const [cls, context] of this._hosts()) {
      const members = new Set(
        registry
          .decoratorsOf(cls)
          .filter((e) => e.def.category === 'endpoint' && e.def.contexts?.includes(context))
          .flatMap((e) => (e.member === undefined ? [] : [e.member])),
      );
      for (const member of members) {
        const handler = `${cls.name}.${member}`;
        const places = (context === 'http' ? routes.get(handler) : undefined) ?? [undefined];
        for (const { def, options } of middlewareChains.compile(cls, member, context).middleware) {
          const rule = RULES.find((r) => def.isA(r.def));
          for (const name of rule === undefined ? [] : (options as readonly string[])) {
            const check = this._collect(
              found,
              this._checkOf(rule?.kind ?? 'permission', name, cls),
              rule?.isDenied === true,
            );
            for (const at of places) {
              check.endpoints.set(`${context} ${handler} ${at?.method ?? ''} ${at?.target ?? ''}`, {
                handler,
                context,
                ...(at?.method === undefined ? {} : { method: at.method }),
                ...(at === undefined ? {} : { target: at.target }),
              });
            }
          }
        }
      }
    }
  }

  /** The permissions, roles and groups of the field rules. */
  private _readFields(found: Map<string, Collected>): void {
    for (const { fqn, operation, isDenied } of FIELD_RULES) {
      const def = registry.get(fqn);
      for (const cls of registry.classesBy(def)) {
        for (const entry of registry.decoratorsOf(cls, { def })) {
          const rule = entry.options as FieldAccessRule;
          const field = `${cls.name}.${entry.member ?? ''}`;
          for (const kind of ['permission', 'role', 'group'] as const) {
            for (const name of rule[kind] ?? []) {
              this._collect(found, this._checkOf(kind, name, cls), isDenied).fields.set(
                `${field} ${operation}`,
                { field, operation },
              );
            }
          }
        }
      }
    }
  }

  /**
   * The classes with handlers that a caller is checked in.
   * @yields {object} A class with the context of its handlers.
   */
  private *_hosts(): Iterable<[AnyClass, string]> {
    for (const def of registry.definitions().filter((d) => d.category === 'host')) {
      for (const context of def.contexts ?? []) {
        if (SECURED_CONTEXTS.includes(context)) {
          for (const cls of registry.classesBy(def)) {
            yield [cls, context];
          }
        }
      }
    }
  }

  /** The mounted routes by the handler that answers them. */
  private _routes(): ReadonlyMap<string, readonly CallEndpointInput[]> {
    const routes = new Map<string, CallEndpointInput[]>();
    for (const endpoint of callEndpointTool.sourced('server')) {
      if (endpoint.handler !== undefined) {
        routes.set(endpoint.handler, [...(routes.get(endpoint.handler) ?? []), endpoint]);
      }
    }
    return routes;
  }

  /** The check as the provider is asked it: a `this:` permission is one on the project. */
  private _checkOf(kind: AccessCheckKind, name: string, cls: AnyClass): AccessCheckInput {
    if (kind !== 'permission') {
      return { kind, name };
    }
    const isOfProject = name.startsWith(THIS);
    const resource = isOfProject ? permissionEvaluation.project : resourceOf(cls);
    return {
      kind,
      name: isOfProject ? name.slice(THIS.length) : name,
      ...(resource === undefined ? {} : { resource }),
    };
  }

  private _collect(
    found: Map<string, Collected>,
    check: AccessCheckInput,
    isDenied: boolean,
  ): Collected {
    const key = this._keyOf(check, isDenied);
    let collected = found.get(key);
    if (collected === undefined) {
      collected = { ...check, isDenied, endpoints: new Map(), fields: new Map() };
      found.set(key, collected);
    }
    return collected;
  }

  private _keyOf(check: AccessCheckInput, isDenied: boolean): string {
    return JSON.stringify([check.kind, check.resource ?? '', check.name, isDenied]);
  }
}

const accessCatalogImpl = new AccessCatalogImpl();

/** What the application checks: `accessCatalog.list()`. */
export const accessCatalog: AccessCatalog = accessCatalogImpl;

/**
 * The declaration of the `security` area of the hub.
 * @internal
 */
export const accessDeclaration = (): AccessDeclaration | undefined =>
  accessCatalogImpl.declaration();

// A lazy class loaded later brings checks the start never saw: the whole list goes up again.
lifecycleExtensions.add({
  name: 'leyyo.security.access-catalog',
  attach: () => {
    let timer: NodeJS.Timeout | undefined;
    const stop = catalog.onLoaded(() => {
      if (hub.transportOf('security') === undefined) {
        return;
      }
      timer ??= setTimeout(() => {
        timer = undefined;
        void hub.redeclare('security');
      }, REDECLARE_MS).unref();
    });
    return () => {
      stop();
      clearTimeout(timer);
    };
  },
});

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.security.access-catalog', () => {
  accessCatalog.$testReset();
});
