import {
  builtin,
  callScope,
  catalog,
  container as globalContainer,
  defineCheck,
  defineInterceptor,
  DeveloperError,
  extraModeOf,
  fieldsOf,
  fieldsOfNode,
  findByFqn,
  isValidFqn,
  logger,
  nameOf,
  Output,
  parseType,
  registry,
  lifecycleExtensions,
  setupError,
  toNode,
  typeRecords,
  VIEW,
  type AnyClass,
  type Container,
  type DecoratorDef,
  type DecoratorEntry,
  type HandlerContext,
  type TypeInput,
  type TypeNode,
} from '@leyyo/core';
import { securityMiddleware } from './stereotypes.ts';
import { Authenticate, FORBIDDEN, LoadPermissions, SECURED_CONTEXTS } from './security.ts';
import { PolicyDeniedError } from './errors/policy-denied.error.ts';
import { securityArea } from './security-area.ts';
import { SUBJECT, subjectLoad } from './subject-load.ts';
import {
  classOf,
  classOfName,
  elementOf,
  fieldNodeOf,
  hasToJson,
  isObjectType,
  isPlain,
  isWritable,
  presentOf,
  RecordShape,
  RecordWalk,
  askAll,
  type AbsentFields,
} from './record-walk.ts';
import { policedClassesOf } from './mapped-bases.ts';
import { FQN } from './leyyo/namespace.ts';

/**
 * Record-level authorization. The security checks answer "may the caller call this endpoint";
 * a policy answers "may the caller do this action on this record". A policy is a class of rule
 * methods for one record class:
 *
 * ```ts
 * @Policy(Order)
 * class OrderPolicy {
 *   @Allow('read', 'update')
 *   owner(order: Order, subject: PolicySubject): boolean {
 *     return order.ownerId === subject.userId;
 *   }
 *
 *   @Deny('update')
 *   closed(order: Order): boolean {
 *     return order.status === 'closed';
 *   }
 * }
 * ```
 *
 * A deny that matches always wins; otherwise one matching allow is enough; without one the
 * action is denied.
 *
 * A DTO written as an interface (a shape: its record is in `types.json`) has no class in source,
 * so its policy names it by its FQN: `@Policy('velo.OrderDto')`. The class leyyo makes for the
 * shape at its first use is matched then; `@Authorize` finds it by the handler's output type.
 */

/**
 * What a policy knows about the caller. Applications add their fields by module augmentation:
 * `declare module '@leyyo/security' { interface PolicySubject { userId: string } }`. Facts of the
 * environment (the time, the country of the IP) belong here too, so rules only read their
 * arguments.
 */
// eslint-disable-next-line @typescript-eslint/no-empty-object-type -- applications extend it by module augmentation
export interface PolicySubject {}

/** Rules of a policy for one kind of record: `policy.for(Order)` or `policy` itself. */
export interface PolicyView<R> {
  /**
   * Whether the subject may do the action on the record. Without a subject, the subject of the
   * active call is used.
   * @throws {DeveloperError} `leyyo.core.policy.missing`, `leyyo.core.policy.no-subject`.
   */
  can(action: string, record: R, subject?: PolicySubject): Promise<boolean>;
  /**
   * Like `can`, but throws when the action is denied.
   * @throws {PolicyDeniedError} 403 when the action is denied.
   */
  authorize(action: string, record: R, subject?: PolicySubject): Promise<void>;
  /** The records the subject may do the action on, in their order. */
  filter<T extends R>(action: string, records: readonly T[], subject?: PolicySubject): Promise<T[]>;
}

/**
 * Finds the policy of a record and runs its rules. Policy instances come from the container,
 * the global one by default.
 */
export interface PolicyEngine extends PolicyView<object> {
  /**
   * The rules for records of the class, also for plain objects of its shape (e.g. rows of a
   * query): `policy.for(Order).can('read', row)`. An interface DTO (a shape) is named by its FQN:
   * `policy.for<OrderDto>('velo.OrderDto')`, resolved at each check.
   * @throws {DeveloperError} `leyyo.security.policy.unknown-record` (on a check) when no class
   * or record of `types.json` has the FQN.
   */
  for<R>(recordClass: (abstract new (...args: never[]) => R) | string): PolicyView<R>;
  /**
   * The policy class of a record class (or of the class or shape with the FQN): its own, or the
   * nearest parent record class's.
   * @throws {DeveloperError} `leyyo.security.policy.missing`,
   * `leyyo.security.policy.unknown-record`.
   */
  policyOf(recordClass: AnyClass | string): AnyClass;
  /**
   * Checks at start that every `@Authorize` is on a route that only reads: an HTTP `GET`, or a
   * GraphQL query, field or subscription (a lifecycle extension calls it). `@Authorize` checks
   * the handler's result, so on a route that writes the write would commit before the 403; an
   * endpoint that says nothing about it (WebSocket, gRPC, events, ...) counts as a write.
   * Checks the classes of the container, or every class of the registry without one; with
   * `classes`, those only (a unit loaded after the start, `catalog.onLoaded`). Checks too that
   * every `@Policy('fqn')` of the registry (or of `classes`) names a class or a record of
   * `types.json`.
   * @throws {DeveloperError} `leyyo.security.policy.authorize-write`,
   * `leyyo.security.policy.unknown-record`.
   */
  verify(container?: Container, classes?: readonly AnyClass[]): void;
}

/** What `@Policy` names: a record class, or the FQN of a class or of a shape. */
export type PolicyRecord = AnyClass | string;

const policyDef = builtin(FQN.of('Policy'), () =>
  registry.define<PolicyRecord, 'class'>({
    fqn: FQN.of('Policy'),
    targets: ['class'],
    inherit: 'none',
    stereotype: 'policy',
    category: 'policy',
    tags: ['security'],
    validate: (record) => {
      const value: unknown = record;
      if (typeof value !== 'function' && !(typeof value === 'string' && isValidFqn(value))) {
        throw new DeveloperError(
          'leyyo.security.policy.no-record',
          '@Policy needs a record class or the FQN of one',
          {
            given: typeof value === 'string' ? value : typeof value,
            hint: 'A policy is found by the class of the record it checks, so @Policy names that class; an interface DTO (a shape) has none in source and is named by its FQN.',
            fix: "Pass the record class, @Policy(Order) class OrderPolicy { ... }, or the FQN of an interface DTO: @Policy('velo.OrderDto').",
          },
        );
      }
    },
  }),
);

/**
 * Marks the class as the policy of a record class; it is injectable, so rules can use services.
 * A policy also covers subclasses of its record class that have no policy of their own. An
 * interface DTO (a shape of `types.json`) is named by its FQN, `@Policy('velo.OrderDto')`: its
 * class is made at its first use, so the FQN is matched then, never at the decoration.
 */
export const Policy = policyDef.factory((record: PolicyRecord) => policyDef.decorate(record));

/** The policy class of each record class, kept as `@Policy` is applied (also later, lazily). */
const policies = new Map<AnyClass, AnyClass>();
/** The policies named by an FQN whose class was not made yet (a shape before its first use). */
const pendingPolicies = new Map<string, AnyClass>();

function duplicatePolicy(record: string, known: AnyClass, owner: AnyClass): DeveloperError {
  return setupError('leyyo.security.policy.duplicate', `${record} has more than one policy`, {
    record,
    policies: [nameOf(known), nameOf(owner)],
    hint: 'The engine finds the one policy of a record class; two would leave it unclear whose rules apply.',
    fix: `Merge the rules of ${nameOf(owner)} into ${nameOf(known)}, or point one of them at a subclass of ${record}.`,
  });
}

/** Keeps the policy of a record class; a second, other one is refused. */
function keepPolicy(record: AnyClass, owner: AnyClass): void {
  const known = policies.get(record);
  if (known !== undefined && known !== owner) {
    throw duplicatePolicy(nameOf(record), known, owner);
  }
  policies.set(record, owner);
}

registry.onApply(policyDef, ({ entry, owner }) => {
  if (owner === undefined) {
    return;
  }
  const record = entry.options;
  if (typeof record !== 'string') {
    keepPolicy(record, owner);
    return;
  }
  const known = pendingPolicies.get(record);
  if (known !== undefined && known !== owner) {
    throw duplicatePolicy(record, known, owner);
  }
  pendingPolicies.set(record, owner);
  settlePolicies();
});

/**
 * Moves the policies named by an FQN to their class once it exists: a class with the FQN, or the
 * class leyyo made for the shape at its first use. Never makes a shape itself, so a policy loaded
 * before `defineShape` of its shape does not freeze the shape's rules.
 */
function settlePolicies(): void {
  for (const [fqn, owner] of pendingPolicies) {
    const target = findByFqn(fqn);
    if (typeof target === 'function') {
      pendingPolicies.delete(fqn);
      keepPolicy(target as AnyClass, owner);
    }
  }
}

/** The policy class of a record class: its own, or the nearest parent record class's. */
function findPolicy(recordClass: AnyClass): AnyClass | undefined {
  if (pendingPolicies.size > 0) {
    settlePolicies();
  }
  for (let cls: unknown = recordClass; typeof cls === 'function';) {
    const policyClass = policies.get(cls as AnyClass);
    if (policyClass !== undefined) {
      return policyClass;
    }
    cls = Object.getPrototypeOf(cls);
  }
  return undefined;
}

/**
 * The class of a record named by its FQN: a class with the FQN, or the class of the shape (made
 * now when it is used first).
 * @throws {DeveloperError} `leyyo.security.policy.unknown-record`.
 */
function recordClassOfFqn(fqn: string): AnyClass {
  const cls = isValidFqn(fqn) ? classOfName(parseType(fqn)) : undefined;
  if (cls === undefined) {
    throw unknownRecord(fqn);
  }
  return cls;
}

/**
 * Whether a record named by its FQN exists, without making its class: a class with the FQN, or a
 * record of `types.json` (a shape, made at its first use).
 */
function hasRecord(fqn: string): boolean {
  return typeof findByFqn(fqn) === 'function' || typeRecords.find(fqn) !== undefined;
}

/** No class or interface DTO has the FQN a policy or a check names. */
function unknownRecord(fqn: string, policyClass?: AnyClass): DeveloperError {
  return new DeveloperError(
    'leyyo.security.policy.unknown-record',
    `No class or interface DTO has the FQN ${fqn}`,
    {
      record: fqn,
      ...(policyClass === undefined ? {} : { policy: nameOf(policyClass) }),
      hint: 'A record named by its FQN is a class with that FQN or an interface DTO whose record is in types.json (written by leyyo extract).',
      fix: `Check the spelling of ${fqn}; for an interface DTO run leyyo extract so types.json has its record.`,
    },
  );
}

function ruleDef(name: 'Allow' | 'Deny'): DecoratorDef<readonly string[]> {
  return builtin(`leyyo.security.${name}`, () =>
    registry.define<readonly string[]>({
      fqn: `leyyo.security.${name}`,
      targets: ['method'],
      repeat: 'multiple',
      inherit: 'inherit',
      category: 'policy',
      tags: ['security'],
      requiresClass: [policyDef],
      validate: (actions) => {
        if (actions.length === 0) {
          throw new DeveloperError(
            'leyyo.security.policy.no-actions',
            `@${name} needs at least one action`,
            {
              decorator: name,
              hint: `A rule runs for the actions its @${name} lists; with none it would never run.`,
              fix: `List the actions: @${name}('read') or @${name}('read', 'update').`,
            },
          );
        }
      },
    }),
  );
}

const allowDef = ruleDef('Allow');
const denyDef = ruleDef('Deny');

/**
 * A rule that allows the actions: `(record, subject) => boolean | Promise<boolean>`. One allow
 * that returns `true` is enough, unless a deny matches.
 */
export const Allow = allowDef.factory((...actions: string[]) => allowDef.decorate(actions));
/** A rule that denies the actions when it returns `true`; a deny always wins. */
export const Deny = denyDef.factory((...actions: string[]) => denyDef.decorate(actions));

const log = logger.named(FQN.of('Policy'));
const securityLog = log.tagged('security');

/** The outcome of the rules of a policy for one action. */
interface Decision {
  readonly isAllowed: boolean;
  /** The rule method that decided; none when no rule matched. */
  readonly rule: string | undefined;
}

class PolicyEngineImpl implements PolicyEngine {
  private readonly _container: () => Container;

  /** Takes where policy instances come from; the global container by default. */
  constructor(containerOf: () => Container = () => globalContainer) {
    this._container = containerOf;
  }

  can(action: string, record: object, subject?: PolicySubject): Promise<boolean> {
    return this._can(this._recordClassOf(record), action, record, subject);
  }

  authorize(action: string, record: object, subject?: PolicySubject): Promise<void> {
    return this._authorize(this._recordClassOf(record), action, record, subject);
  }

  filter<T extends object>(
    action: string,
    records: readonly T[],
    subject?: PolicySubject,
  ): Promise<T[]> {
    return this._filter(records, (r) => this.can(action, r, subject));
  }

  for<R>(recordClass: (abstract new (...args: never[]) => R) | string): PolicyView<R> {
    // An FQN is resolved at each check: its shape may be made after this view.
    const classOf = (): AnyClass =>
      typeof recordClass === 'string' ? recordClassOfFqn(recordClass) : recordClass;
    return {
      can: (action, record, subject) => this._can(classOf(), action, record, subject),
      authorize: (action, record, subject) => this._authorize(classOf(), action, record, subject),
      filter: (action, records, subject) =>
        this._filter(records, (r) => this._can(classOf(), action, r, subject)),
    };
  }

  /**
   * The policy class of a record class: its own, or the nearest parent record class's. Read on
   * every call, so a policy loaded later (a subclass's) is seen at once.
   * @throws {DeveloperError} `leyyo.security.policy.missing`,
   * `leyyo.security.policy.unknown-record`.
   */
  policyOf(recordClass: AnyClass | string): AnyClass {
    const cls = typeof recordClass === 'string' ? recordClassOfFqn(recordClass) : recordClass;
    const policyClass = findPolicy(cls);
    if (policyClass !== undefined) {
      return policyClass;
    }
    throw new DeveloperError(
      'leyyo.security.policy.missing',
      `${nameOf(cls)} has no policy; plain objects need policy.for(RecordClass)`,
      {
        record: nameOf(cls),
        hint: "The engine finds a policy by the class of the record (or a parent class); a plain object has none, and @Authorize reads it from the handler's output type only when that type names a class or an interface DTO with a policy.",
        fix: `Define @Policy(${nameOf(cls)}) class ...Policy { @Allow('read') ... } (an interface DTO by its FQN: @Policy('velo.OrderDto')); for plain rows use policy.for(RecordClass).can(...) or @Authorize(action, { record: RecordClass }).`,
      },
    );
  }

  verify(container?: Container, classes?: readonly AnyClass[]): void {
    const checked =
      classes !== undefined
        ? classes.filter((c) => registry.has(c, authorizeDef))
        : container === undefined
          ? registry.classesBy(authorizeDef)
          : container.classesBy(authorizeDef);
    for (const cls of checked) {
      for (const { member } of registry.decoratorsOf(cls, { def: authorizeDef })) {
        if (member === undefined) {
          continue;
        }
        const write = registry
          .decoratorsOf(cls, { member, category: 'endpoint' })
          .find((e) => !this._isRead(e));
        if (write !== undefined) {
          throw this._authorizeOnWrite(cls, member, write);
        }
      }
    }
    // A record named by its FQN exists at start, so a typo fails here, not at the first check.
    const policyClasses =
      classes !== undefined
        ? classes.filter((c) => registry.has(c, policyDef))
        : registry.classesBy(policyDef);
    for (const cls of policyClasses) {
      for (const { options } of registry.decoratorsOf(cls, { def: policyDef })) {
        if (typeof options === 'string' && !hasRecord(options)) {
          throw unknownRecord(options, cls);
        }
      }
    }
  }

  /** Whether the endpoint only reads, by what its options say: an HTTP method, a GraphQL kind. */
  private _isRead(endpoint: DecoratorEntry): boolean {
    const options: unknown = endpoint.options;
    if (typeof options !== 'object' || options === null) {
      return false;
    }
    const { method, kind } = options as Partial<Record<'method' | 'kind', unknown>>;
    const contexts = endpoint.def.contexts ?? [];
    if (contexts.includes('http')) {
      return method === 'GET';
    }
    if (contexts.includes('graphql')) {
      return typeof kind === 'string' && kind !== 'mutation';
    }
    return false;
  }

  private _authorizeOnWrite(
    cls: AnyClass,
    member: string,
    endpoint: DecoratorEntry,
  ): DeveloperError {
    const where = `${nameOf(cls)}.${member}`;
    return new DeveloperError(
      'leyyo.security.policy.authorize-write',
      `@Authorize on ${where} is on a route that writes`,
      {
        where,
        endpoint: endpoint.def.fqn,
        hint: '@Authorize runs the handler first and checks its result, so on a route that writes the write would commit before the 403. It is only for routes that read: an HTTP GET, a GraphQL query, field or subscription.',
        fix: `Check the record before the handler: @AuthorizeRecord('update') on ${where} (the store finds only a record the caller may act on); for a list (also a POST .../filter, which reads) filter in the query with @AuthorizeQuery('see'), which keeps an exact total; or call policy.authorize(action, record) in the handler before the write.`,
      },
    );
  }

  private _recordClassOf(record: unknown): AnyClass {
    if (typeof record !== 'object' || record === null) {
      throw new DeveloperError(
        'leyyo.security.policy.not-a-record',
        'A policy checks objects only',
        {
          type: record === null ? 'null' : typeof record,
          hint: 'A policy decides on records, which are objects; a handler or caller passed something else.',
          fix: 'Pass the record object itself (not its id), or leave @Authorize off handlers that do not return records.',
        },
      );
    }
    // By the prototype: an own data key `constructor` (a plain row, a record filled from stored
    // data) would name no class and fail the check, in a filtered list for every record.
    return (
      (Object.getPrototypeOf(record) as { constructor: AnyClass } | null)?.constructor ?? Object
    );
  }

  private async _can(
    recordClass: AnyClass,
    action: string,
    record: unknown,
    subject: PolicySubject | undefined,
  ): Promise<boolean> {
    const policyClass = this.policyOf(recordClass);
    const decision = await this._decide(policyClass, action, record, this._subjectOf(subject));
    log.debug('policy decision', () => ({
      action,
      policy: nameOf(policyClass),
      allowed: decision.isAllowed,
      ...(decision.rule === undefined ? {} : { rule: decision.rule }),
    }));
    return decision.isAllowed;
  }

  private async _authorize(
    recordClass: AnyClass,
    action: string,
    record: unknown,
    subject: PolicySubject | undefined,
  ): Promise<void> {
    if (await this._can(recordClass, action, record, subject)) {
      return;
    }
    const policy = nameOf(this.policyOf(recordClass));
    securityLog.info('access denied', { action, policy });
    throw new PolicyDeniedError({ action, policy });
  }

  private async _filter<T>(
    records: readonly T[],
    can: (record: T) => Promise<boolean>,
  ): Promise<T[]> {
    const allowed = await Promise.all(records.map(can));
    return records.filter((_r, index) => allowed[index] === true);
  }

  private _subjectOf(subject: PolicySubject | undefined): PolicySubject {
    if (subject !== undefined) {
      return subject;
    }
    const scope = callScope();
    const current = scope?.isActive === true ? scope.find(SUBJECT) : undefined;
    if (current === undefined) {
      throw new DeveloperError(
        'leyyo.security.policy.no-subject',
        'No policy subject: pass one or load it with @LoadSubject',
        {
          hint: 'Rules decide for a subject; without one given, the engine reads SUBJECT of the active call, which was not set.',
          fix: 'Pass the subject: policy.can(action, record, subject), or put @LoadSubject() on the API: loadSubject of the security provider gives it.',
        },
      );
    }
    return current;
  }

  private async _decide(
    policyClass: AnyClass,
    action: string,
    record: unknown,
    subject: PolicySubject,
  ): Promise<Decision> {
    const instance = this._container().get(policyClass) as Record<string, unknown>;
    const rules = (def: DecoratorDef<readonly string[]>): string[] =>
      registry
        .decoratorsOf(policyClass, { def })
        .flatMap((e) =>
          e.member !== undefined && (e.options as readonly string[]).includes(action)
            ? [e.member]
            : [],
        );
    for (const rule of new Set(rules(denyDef))) {
      if (await this._run(policyClass, instance, rule, record, subject)) {
        return { isAllowed: false, rule };
      }
    }
    for (const rule of new Set(rules(allowDef))) {
      if (await this._run(policyClass, instance, rule, record, subject)) {
        return { isAllowed: true, rule };
      }
    }
    return { isAllowed: false, rule: undefined };
  }

  private async _run(
    policyClass: AnyClass,
    instance: Record<string, unknown>,
    rule: string,
    record: unknown,
    subject: PolicySubject,
  ): Promise<boolean> {
    const method = instance[rule];
    const result: unknown =
      typeof method === 'function'
        ? await (method as (r: unknown, s: PolicySubject) => unknown).call(
            instance,
            record,
            subject,
          )
        : undefined;
    if (typeof result !== 'boolean') {
      throw new DeveloperError(
        'leyyo.security.policy.not-boolean',
        `Rule ${nameOf(policyClass)}.${rule} must return a boolean`,
        {
          policy: nameOf(policyClass),
          rule,
          hint: 'A rule answers yes or no; any other value (undefined from a missing return) would be read as a decision.',
          fix: `Return true or false from ${nameOf(policyClass)}.${rule} on every path (or a Promise<boolean>).`,
        },
      );
    }
    return result;
  }
}

/** The policy engine of the process. */
export const policy: PolicyEngine = new PolicyEngineImpl();

const loadSubjectDef = builtin(FQN.of('LoadSubject'), () =>
  securityMiddleware(
    defineCheck({
      fqn: FQN.of('LoadSubject'),
      contexts: SECURED_CONTEXTS,
      tags: ['security'],
      after: [Authenticate, LoadPermissions],
      failure: FORBIDDEN,
      callback: async (ctx: HandlerContext) => {
        const subject = await securityArea.get(ctx.host.name).loadSubject(ctx);
        if (subject === false) {
          return false;
        }
        await subjectLoad.$leyyo.apply(ctx, subject);
        return true;
      },
    }),
  ),
);
/**
 * Builds the caller as policies see it and writes it to `SUBJECT`, once per call: `loadSubject` of
 * the security provider answers; `false` answers 403. A provider that does not answer it fails
 * the start. The writing is replaceable: `subjectLoad.setApply(...)`.
 */
export const LoadSubject = loadSubjectDef.factory(() => loadSubjectDef.decorate());

// At start: `@LoadSubject` in use needs a provider that answers it.
lifecycleExtensions.add({
  name: 'leyyo.security.LoadSubject',
  attach: () => {
    securityArea.requireHook(registry.get(LoadSubject), 'loadSubject', 'LoadSubject');
    // The classes of a unit loaded after the start are checked before they serve.
    return catalog.onLoaded(({ classes }) => {
      securityArea.requireHook(registry.get(LoadSubject), 'loadSubject', 'LoadSubject', classes);
    });
  },
});

/** Options of `@Authorize`. */
export interface AuthorizeOptions {
  /**
   * A list result: `filter` (default) drops the records the caller may not see, and the ones that
   * hold such a record in a single field; `deny` answers 403 when one of them is denied.
   */
  readonly list?: 'filter' | 'deny';
  /**
   * The record class (or the FQN of a class or of an interface DTO), when the handler returns
   * plain objects and its output type names no record with a policy.
   */
  readonly record?: PolicyRecord;
  /**
   * Keys of a record, or of a list answer beside `items`, that go out unchecked:
   * `{ record: Order, others: ['owner'] }`. A field the record class names is vouched for by the
   * handler: whatever is in it goes out, instances of a class with a policy too. A key the class
   * does not name is said to hold no record, though what is in it looks like one: an instance of
   * a class with a policy in it is still refused, and a value nested deeper than 8 levels. Only
   * for the records of the answer, not for the ones inside them: vouch for the field that leads
   * there.
   */
  readonly others?: readonly string[];
}

interface AuthorizeSpec extends AuthorizeOptions {
  readonly action: string;
}

/** A list answer, `{ items, pagination }` (the `pag` rules). */
interface ListEnvelope {
  readonly items: readonly unknown[];
  readonly pagination: object;
}

function isListEnvelope(value: unknown): value is ListEnvelope {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const { items, pagination } = value as Partial<Record<'items' | 'pagination', unknown>>;
  return Array.isArray(items) && typeof pagination === 'object' && pagination !== null;
}

/**
 * The pagination of a list whose records went through `@Authorize`: `total` would count the
 * records the caller may not see (also on the other pages, which are not read), so it is left
 * out and `more` (the `pag` field of lists that don't count) says whether records follow.
 */
function uncounted(pagination: object, read: number): object {
  const { total, ...rest } = pagination as Partial<Record<'total' | 'offset' | 'more', unknown>>;
  if (typeof rest.more === 'boolean' || typeof total !== 'number') {
    return rest;
  }
  const offset = typeof rest.offset === 'number' ? rest.offset : 0;
  return { ...rest, more: offset + read < total };
}

/** The output type of each handler that `@Authorize` read, by host class and method. */
const outputNodes = new WeakMap<AnyClass, Map<string, TypeNode | null>>();

/**
 * The output type of a handler: its `@Output`, or the signature `leyyo extract` recorded in
 * `types.json`. Read once per handler; `null` when it has none.
 */
function outputNodeOf(host: AnyClass, member: string): TypeNode | null {
  let byMember = outputNodes.get(host);
  if (byMember === undefined) {
    byMember = new Map();
    outputNodes.set(host, byMember);
  }
  let node = byMember.get(member);
  if (node === undefined) {
    const declared = registry.decoratorsOf(host, { member, def: registry.get(Output) })[0];
    const type =
      (declared?.options as { readonly type?: TypeInput } | undefined)?.type ??
      typeRecords.signatureOf(host, member)?.output;
    // The handler compiled this type before it ran, so it parses.
    node = type === undefined ? null : toNode(type);
    byMember.set(member, node);
  }
  return node;
}

/**
 * The record class with a policy that a type names: the type itself (a class, an interface DTO),
 * the item of a list (`Order[]`, `Array<Order>`), the one member of an optional type
 * (`Order | undefined`), or a type argument of a generic answer (`Page<OrderDto>`).
 */
function policyRecordOfNode(node: TypeNode, depth = 0): AnyClass | undefined {
  if (depth > 8) {
    return undefined;
  }
  switch (node.kind) {
    case 'ref': {
      const cls = classOfName(node);
      if (cls !== undefined && findPolicy(cls) !== undefined) {
        return cls;
      }
      for (const arg of node.args) {
        const found = policyRecordOfNode(arg, depth + 1);
        if (found !== undefined) {
          return found;
        }
      }
      return undefined;
    }
    case 'array':
      return policyRecordOfNode(node.item, depth + 1);
    case 'union': {
      const members = node.items.filter(
        (i) =>
          !(i.kind === 'literal' && i.value === null) &&
          !(i.kind === 'ref' && ['undefined', 'null', 'void'].includes(i.name)),
      );
      return members.length === 1 && members[0] !== undefined
        ? policyRecordOfNode(members[0], depth + 1)
        : undefined;
    }
    case 'literal':
    case 'tuple':
    case 'intersection':
      return undefined;
  }
}

/** The type of the items of a list type (`Order[]`, `List<Order>`). */
function itemOf(node: TypeNode): TypeNode | undefined {
  return node.kind === 'array' || (node.kind === 'ref' && ['Array', 'List'].includes(node.name))
    ? elementOf(node)
    : undefined;
}

/**
 * The type the output casts a record of the answer to: the output type itself, the item of its
 * list, or of the `items` of its page for a list answer (`isPage`). A class with `items` of its
 * own (an order and its lines) is no page of them.
 */
function castNodeOf(ctx: HandlerContext, isPage: boolean): TypeNode | undefined {
  const output = outputNodeOf(ctx.host, ctx.member);
  const types = output === null ? [] : presentOf(output);
  const [node] = types;
  if (node === undefined || types.length > 1) {
    return undefined;
  }
  if (!isPage) {
    return itemOf(node) ?? node;
  }
  const cls = classOfName(node);
  const items = fieldsOfNode(node)?.find((f) => f.name === 'items');
  return cls === undefined || items === undefined
    ? undefined
    : itemOf(fieldNodeOf(items, cls, node));
}

/**
 * Whether the output of a handler drops every key a record class does not name: its type is that
 * class itself, its list, or its page for a list answer (`isPage`), and the class keeps no
 * undeclared key.
 */
function dropsUnnamed(ctx: HandlerContext, cls: AnyClass, isPage: boolean): boolean {
  const record = castNodeOf(ctx, isPage);
  return record !== undefined && classOfName(record) === cls && extraModeOf(cls) !== 'allow';
}

/**
 * The policies `@Authorize` checks a handler's result with: the record class given, else the
 * class of each record; a plain record (an interface DTO has no class in source) is checked as
 * the record of the handler's output type, when that type names one with a policy.
 */
function authorizeViewOf(ctx: HandlerContext, spec: AuthorizeSpec): PolicyView<object> {
  if (spec.record !== undefined) {
    return policy.for(spec.record);
  }
  const node = outputNodeOf(ctx.host, ctx.member);
  const output = node === null ? undefined : policyRecordOfNode(node);
  if (output === undefined) {
    return policy;
  }
  const typed = policy.for(output);
  const viewOf = (record: object): PolicyView<object> => (isPlain(record) ? typed : policy);
  return {
    can: (action, record, subject) => viewOf(record).can(action, record, subject),
    authorize: (action, record, subject) => viewOf(record).authorize(action, record, subject),
    filter: async (action, records, subject) => {
      const allowed = await Promise.all(records.map((r) => viewOf(r).can(action, r, subject)));
      return records.filter((_r, index) => allowed[index] === true);
    },
  };
}

/** Whether a value gives its items one by one: a list, a set, a map, a generator; never a text. */
function isIterable(value: object): boolean {
  return Symbol.iterator in value || Symbol.asyncIterator in value;
}

const MAX_ANSWER_DEPTH = 8;

function isPoliced(cls: AnyClass): boolean {
  return findPolicy(cls) !== undefined;
}

/** Whether the value is an instance of a class with a policy. */
function hasOwnPolicy(value: object): boolean {
  const cls = classOf(value);
  return cls !== undefined && isPoliced(cls);
}

/** A record as its rules find it: what they read of its absent fields is noted. */
function noting(record: object, { names, read }: AbsentFields): object {
  const note = (key: string | symbol): void => {
    if (typeof key === 'string' && names.has(key)) {
      read.add(key);
    }
  };
  return new Proxy(record, {
    get: (target, key, receiver): unknown => {
      note(key);
      return Reflect.get(target, key, receiver);
    },
    has: (target, key) => {
      note(key);
      return Reflect.has(target, key);
    },
    getOwnPropertyDescriptor: (target, key) => {
      note(key);
      return Reflect.getOwnPropertyDescriptor(target, key);
    },
    // A copy or a list of its keys lacks each of them.
    ownKeys: (target) => {
      names.forEach(note);
      return Reflect.ownKeys(target);
    },
  });
}

/** Finds what may be a record of one class in the parts of an answer `@Authorize` does not check. */
class RecordSearch {
  /** The names of the fields of the class. */
  readonly fields: ReadonlySet<string>;
  private readonly _shape: RecordShape | undefined;

  /** Without a class only an instance of a class with a policy is known as a record. */
  constructor(private readonly _cls: AnyClass | undefined) {
    this._shape = _cls === undefined ? undefined : new RecordShape(_cls);
    this.fields = this._shape?.fields ?? new Set();
  }

  /**
   * Whether a value holds a record, itself or at any depth, told item by item by what of it leaves:
   * the answer of its `toJSON`, else its own values, whatever its class. An instance of a class with
   * a policy is a record too. With `isNamed` the developer said the value holds none (`others`), so
   * an object is no longer told by its fields.
   */
  isIn(value: unknown, isNamed: boolean): boolean {
    return this._isIn(value, isNamed, 0, new Set());
  }

  private _isIn(
    value: unknown,
    isNamed: boolean,
    depth: number,
    seen: Set<object>,
    isWritten = false,
  ): boolean {
    if (!isWritable(value) || ArrayBuffer.isView(value)) {
      return false;
    }
    if (depth > MAX_ANSWER_DEPTH) {
      // Deeper than any answer: refused, never passed unread.
      return true;
    }
    const own = classOf(value);
    if (
      (this._cls !== undefined && value instanceof this._cls) ||
      (own !== undefined && policedClassesOf(own, isPoliced).length > 0)
    ) {
      return true;
    }
    const isInside = (item: unknown): boolean => this._isIn(item, isNamed, depth + 1, seen);
    if (!isWritten && hasToJson(value)) {
      // JSON asks once: of the answer its own values leave.
      if (this._isIn(value.toJSON(''), isNamed, depth + 1, seen, true)) {
        return true;
      }
      // An output other than `object` sends its own fields all the same.
    }
    if (seen.has(value)) {
      return false;
    }
    seen.add(value);
    if (Array.isArray(value) || value instanceof Set || value instanceof Map) {
      return [...value.values()].some(isInside);
    }
    if (isIterable(value) && this._cls !== undefined && !isNamed) {
      // Could only be told by reading it.
      return true;
    }
    return (
      (!isNamed && this._shape?.isRecord(value) === true) || Object.values(value).some(isInside)
    );
  }
}

/** The error of an answer that holds records where `@Authorize` does not check them. */
function unknownWrapper(
  ctx: HandlerContext,
  cls: AnyClass | undefined,
  answer: object,
  message: string,
  fix?: string,
): DeveloperError {
  const record = cls === undefined ? undefined : nameOf(cls);
  return new DeveloperError(
    'leyyo.security.policy.unknown-wrapper',
    `@Authorize cannot check the answer of ${nameOf(ctx.host)}.${ctx.member}: ${message}`,
    {
      host: nameOf(ctx.host),
      member: ctx.member,
      ...(record === undefined ? {} : { record }),
      keys: Object.keys(answer),
      hint: 'A list is an array, a Set, a Map, a stream or { items, pagination }, of the records themselves; a record anywhere else (in another wrapper, in a key the record class does not name, in a key beside items) would go out unchecked. An object of any class, or what its toJSON answers, counts as a record when it has every required field of the record class, or one that a field rule can hide.',
      fix:
        fix ??
        `When the key holds no record, name it: { record: ${record ?? 'Order'}, others: ['owner'] }. When the answer is a record with more in it, give its own class as the record, { record: ${record ?? 'Order'}Detail }, or add the field to ${record ?? 'the record class'}; the policies check the records in a field the class names. Otherwise answer { items, pagination } (pagination: {} for a list that is not paged) or the array, or check the records in the handler with policy.for(...).filter(...) and leave @Authorize out.`,
    },
  );
}

/** The record class of a handler's answer: the one given, else the one its output type names. */
function recordClassOf(ctx: HandlerContext, spec: AuthorizeSpec): AnyClass | undefined {
  if (spec.record !== undefined) {
    return typeof spec.record === 'string' ? recordClassOfFqn(spec.record) : spec.record;
  }
  const node = outputNodeOf(ctx.host, ctx.member);
  return node === null ? undefined : policyRecordOfNode(node);
}

/**
 * Refuses a list answer with a record in another key than `items` (`{ items, pagination, first }`).
 * @throws {DeveloperError} `leyyo.security.policy.unknown-wrapper`.
 */
function refuseHidden(ctx: HandlerContext, spec: AuthorizeSpec, answer: object): void {
  const others = Object.entries(answer).filter(([key]) => key !== 'items');
  const cls = recordClassOf(ctx, spec);
  const search = new RecordSearch(cls);
  const hiding = others.find(([key, value]) =>
    search.isIn(value, spec.others?.includes(key) === true),
  );
  if (hiding !== undefined) {
    throw unknownWrapper(ctx, cls, answer, `its key ${hiding[0]}, beside items, holds a record`);
  }
}

/**
 * Refuses a result, or an element of one, that is no record but wraps some (`{ items, total }`,
 * `{ data: [...] }`, `{ parcel }`, a list in a list): checked as one record, its fields would answer
 * no rule and the records in it would go out unchecked. Told by the fields of the record class: none
 * of them is in the result, or a key the class does not name holds records. An instance of the class
 * is a record, but one with such a key is refused too. A class without fields says nothing but of
 * iterables, and a key that the output drops is not searched.
 * @throws {DeveloperError} `leyyo.security.policy.unknown-wrapper`.
 */
function refuseWrapper(
  ctx: HandlerContext,
  spec: AuthorizeSpec,
  result: unknown,
  isPage: boolean,
): void {
  if (typeof result !== 'object' || result === null) {
    // The policy refuses a value that is no object.
    return;
  }
  const given = recordClassOf(ctx, spec);
  // Without { record }, an instance is checked by its own class.
  const cls =
    spec.record !== undefined ||
    isPlain(result) ||
    isIterable(result) ||
    (given !== undefined && result instanceof given)
      ? given
      : classOf(result);
  if (cls === undefined) {
    return;
  }
  const isRecord = result instanceof cls;
  if (!isRecord && (isIterable(result) || hasOwnPolicy(result))) {
    throw unknownWrapper(ctx, cls, result, `it is no ${nameOf(cls)} and no list of them`);
  }
  const search = new RecordSearch(cls);
  if (search.fields.size === 0) {
    return;
  }
  // A subclass names its own fields too.
  const own = isRecord ? classOf(result) : undefined;
  const named =
    own === undefined || own === cls ? search.fields : new Set(fieldsOf(own).map((f) => f.name));
  const entries = Object.entries(result);
  if (!isRecord && entries.length > 0 && entries.every(([key]) => !named.has(key))) {
    throw unknownWrapper(ctx, cls, result, `it is no ${nameOf(cls)} and no list of them`);
  }
  const unnamed = entries.filter(([key]) => !named.has(key));
  if (unnamed.length === 0 || dropsUnnamed(ctx, cls, isPage)) {
    return;
  }
  const hiding = unnamed.find(([key, value]) =>
    search.isIn(value, spec.others?.includes(key) === true),
  );
  if (hiding !== undefined) {
    throw unknownWrapper(
      ctx,
      cls,
      result,
      `its key ${hiding[0]}, which ${nameOf(cls)} does not name, holds a record`,
    );
  }
}

/** The option with which a handler vouches for a field, by the path of a record in it. */
function vouching(field: string): string {
  return `others: ['${/^[^.[]*/.exec(field)?.[0] ?? field}']`;
}

/** A denied record in a field of a record of an answer, for the developer. */
function fieldDenial(
  where: string,
  action: string,
  cls: AnyClass,
  field: string,
  read: readonly string[],
): { readonly policy: string; readonly hint: string; readonly fix: string } {
  const name = nameOf(policy.policyOf(cls));
  const reason =
    read.length === 0
      ? ''
      : `A rule of ${name} reads ${read.join(', ')}, which the record in ${field} does not hold: the type of the field was made from ${nameOf(cls)}, and a rule never decides on what a type leaves out. `;
  return {
    policy: name,
    hint: `${reason}@Authorize checks the records in the fields of a record too: a denied one is dropped from a list; in a single field it takes the nearest entry of a list above it out, and refuses the answer when there is none (or under list: 'deny').`,
    fix: `Load into ${field} of ${where} only what the caller may see, answer a DTO without it, give ${name} an @Allow('${action}') rule that fits, or vouch for the field in the handler: ${vouching(field)}.`,
  };
}

/**
 * The refusal of an answer that holds a denied record in a field. The `$` params stay on the server:
 * the caller learns of no record there.
 */
function fieldDenied(
  where: string,
  action: string,
  cls: AnyClass,
  field: string,
  read: readonly string[],
): Error {
  const { policy: name, hint, fix } = fieldDenial(where, action, cls, field, read);
  securityLog.info('access denied', { action, policy: name, field, fix });
  return new PolicyDeniedError({ action, policy: name, $field: field, $hint: hint, $fix: fix });
}

/** The view an output names (`@Output(Order, { view: 'full' })`). */
function outputViewOf(ctx: HandlerContext): string | undefined {
  const declared = registry.decoratorsOf(ctx.host, {
    member: ctx.member,
    def: registry.get(Output),
  })[0];
  return (declared?.options as { readonly view?: string } | undefined)?.view;
}

/** The check of the records of one answer, whatever holds them. */
class AnswerCheck {
  private readonly _view: PolicyView<object>;
  private readonly _subject: PolicySubject | undefined;
  private readonly _cls: AnyClass | undefined;

  /** The decisions made so far, by policy class and record, so a record met again is not asked. */
  private _decisions = new Map<AnyClass, Map<object, Promise<boolean>>>();
  /** What was logged of the records left out, one of each kind. */
  private readonly _logged = new Set<string>();

  constructor(
    private readonly _ctx: HandlerContext,
    private readonly _spec: AuthorizeSpec,
  ) {
    this._view = authorizeViewOf(_ctx, _spec);
    this._subject = _ctx.find(SUBJECT);
    this._cls = recordClassOf(_ctx, _spec);
  }

  /**
   * What of a result, or of an element of one, leaves: the answer of its `toJSON`, which is then
   * checked and sent itself, so it is asked once. A record, of the class or with a policy of its
   * own, stays: its fields are checked.
   * @throws {DeveloperError} `leyyo.security.policy.unknown-wrapper` for a DTO with a `toJSON`: its
   * field rules and pipes need the instance.
   */
  leaving(result: unknown): unknown {
    let leaving = result;
    for (let depth = 0; depth <= MAX_ANSWER_DEPTH; depth++) {
      if (
        !isWritable(leaving) ||
        (this._cls !== undefined && leaving instanceof this._cls) ||
        hasOwnPolicy(leaving) ||
        !hasToJson(leaving)
      ) {
        return leaving;
      }
      const cls = classOf(leaving);
      if (cls !== undefined && fieldsOf(cls).length > 0) {
        throw unknownWrapper(
          this._ctx,
          this._cls,
          leaving,
          `what the toJSON of ${nameOf(cls)} answers cannot be read before it is sent`,
          'Leave toJSON out of the DTO (its fields and their pipes say what is sent), or answer the record itself or a plain object.',
        );
      }
      const written = leaving.toJSON('');
      if (written === leaving) {
        return leaving;
      }
      leaving = written;
    }
    throw unknownWrapper(
      this._ctx,
      this._cls,
      {},
      'its toJSON answers another toJSON, again and again',
    );
  }

  /** One record: allowed, with the records in its fields, or a 403. */
  async one(record: object): Promise<object> {
    refuseWrapper(this._ctx, this._spec, record, false);
    await this._authorize(record);
    const leaving = (await this._leavingOf([record], false, false)).get(record);
    if (leaving === undefined) {
      // Never reached: a single record that cannot leave is refused.
      throw new PolicyDeniedError({ action: this._spec.action });
    }
    return leaving;
  }

  /**
   * The records of a list the caller may see, or a 403 (`list: 'deny'`); `isPage` for the items of
   * a list answer.
   */
  async list(given: readonly unknown[], isPage = false): Promise<object[]> {
    const records = given.map((r) => this.leaving(r)) as readonly object[];
    const leaving = await this._list(records, isPage);
    return records.flatMap((r) => leaving.get(r) ?? []);
  }

  async set(records: ReadonlySet<unknown>): Promise<ReadonlySet<unknown>> {
    return new Set(await this.list([...records]));
  }

  async map(records: ReadonlyMap<unknown, unknown>): Promise<ReadonlyMap<unknown, unknown>> {
    const given = [...records].map(([key, r]) => [key, this.leaving(r) as object] as const);
    const leaving = await this._list(
      given.map(([, record]) => record),
      false,
    );
    return new Map(
      given.flatMap(([key, r]) => {
        const sent = leaving.get(r);
        return sent === undefined ? [] : [[key, sent] as const];
      }),
    );
  }

  /** What leaves of each record of a list the caller may see. */
  private async _list(
    records: readonly object[],
    isPage: boolean,
  ): Promise<ReadonlyMap<object, object>> {
    for (const record of records) {
      refuseWrapper(this._ctx, this._spec, record, isPage);
    }
    // A stream may fill one object again for each record, so no decision outlives its list.
    this._decisions = new Map();
    if (this._isFiltering) {
      const allowed = new Set<object>();
      await askAll(records, async (record) => {
        if (await this._can(record)) {
          allowed.add(record);
        }
      });
      return this._leavingOf(
        records.filter((r) => allowed.has(r)),
        isPage,
        true,
      );
    }
    for (const record of records) {
      await this._authorize(record);
    }
    return this._leavingOf(records, isPage, true);
  }

  private get _isFiltering(): boolean {
    return (this._spec.list ?? 'filter') === 'filter';
  }

  /**
   * What leaves of allowed records, by the record: the records in their fields are checked too. A
   * record of a list (`isList`) that cannot leave without a denied one is missing.
   */
  private async _leavingOf(
    records: readonly object[],
    isPage: boolean,
    isList: boolean,
  ): Promise<ReadonlyMap<object, object>> {
    const distinct = [...new Set(records)];
    const { action } = this._spec;
    const where = `${nameOf(this._ctx.host)}.${this._ctx.member}`;
    const output = outputNodeOf(this._ctx.host, this._ctx.member);
    const walk = new RecordWalk({
      record: this._cls,
      view: this._ctx.find(VIEW) ?? outputViewOf(this._ctx),
      vouched: this._spec.others ?? [],
      isFiltering: this._isFiltering,
      isWhole: output !== null && isObjectType(output),
      hasPolicy: isPoliced,
      isAllowed: (cls, record, absent) =>
        absent === undefined ? this._decide(cls, record) : this._decideWithout(cls, record, absent),
      denied: (cls, field, read) => fieldDenied(where, action, cls, field, read),
      leftOut: (cls, field, read) => {
        const { policy: name, fix } = fieldDenial(where, action, cls, field, read);
        this._logOnce('access denied: an entry of a list is left out for a record in it', {
          action,
          policy: name,
          field,
          fix,
        });
      },
      tooDeep: (field) =>
        unknownWrapper(
          this._ctx,
          this._cls,
          {},
          `${field} is nested deeper than 64 levels`,
          `Load fewer levels into ${field}, answer a DTO without it, or vouch for it: ${vouching(field)}.`,
        ),
    });
    const leaving = await walk.leaving(distinct, castNodeOf(this._ctx, isPage), isList);
    return new Map(
      distinct.flatMap((r, index) => {
        const sent = leaving[index];
        return sent === undefined ? [] : [[r, sent] as const];
      }),
    );
  }

  /** Logs what is left out of a list once for an answer, not for each row. */
  private _logOnce(message: string, fields: Readonly<Record<string, unknown>>): void {
    const kind = JSON.stringify([message, fields]);
    if (!this._logged.has(kind)) {
      this._logged.add(kind);
      securityLog.info(message, fields);
    }
  }

  /** The class whose policy decides a record of the answer. */
  private _classOf(record: object): AnyClass | undefined {
    return this._spec.record !== undefined || isPlain(record) ? this._cls : classOf(record);
  }

  private _can(record: object): Promise<boolean> {
    // A value that is no object is refused by the policy.
    const cls = isWritable(record) ? this._classOf(record) : undefined;
    return cls === undefined
      ? this._view.can(this._spec.action, record, this._subject)
      : this._decide(cls, record);
  }

  private async _authorize(record: object): Promise<void> {
    if (await this._can(record)) {
      return;
    }
    const { action } = this._spec;
    const denied = { action, policy: nameOf(policy.policyOf(this._classOf(record) ?? Object)) };
    securityLog.info('access denied', denied);
    throw new PolicyDeniedError(denied);
  }

  private _decide(cls: AnyClass, record: object): Promise<boolean> {
    const policyClass = policy.policyOf(cls);
    let decisions = this._decisions.get(policyClass);
    if (decisions === undefined) {
      decisions = new Map();
      this._decisions.set(policyClass, decisions);
    }
    let decision = decisions.get(record);
    if (decision === undefined) {
      decision = policy.for(cls).can(this._spec.action, record, this._subject);
      decisions.set(record, decision);
    }
    return decision;
  }

  /** Decides a record that lacks fields of its class: denied when a rule reads one of them. */
  private async _decideWithout(
    cls: AnyClass,
    record: object,
    absent: AbsentFields,
  ): Promise<boolean> {
    const { action } = this._spec;
    let isAllowed = false;
    try {
      isAllowed = await policy.for(cls).can(action, noting(record, absent), this._subject);
    } catch (e) {
      // A rule may fail on the field it did not find.
      if (absent.read.size === 0) {
        throw e;
      }
    }
    if (absent.read.size === 0) {
      return isAllowed;
    }
    this._logOnce('access denied: a rule reads a field the record does not hold', {
      action,
      policy: nameOf(policy.policyOf(cls)),
      record: nameOf(cls),
      absent: [...absent.read],
    });
    return false;
  }

  /**
   * The records of a stream, each checked when it is read. The source is asked and closed as the
   * reader asks and closes, also by a reader that leaves before its first record.
   */
  stream(source: AsyncIterable<unknown>): AsyncIterable<unknown> {
    return {
      [Symbol.asyncIterator]: (): AsyncIterator<unknown> => {
        const records = source[Symbol.asyncIterator]();
        let isRead = false;
        const close = async (): Promise<IteratorResult<unknown>> => {
          const { destroy } = source as { readonly destroy?: unknown };
          if (!isRead && typeof destroy === 'function') {
            // The iterator of a Node stream nobody read has not begun, so its end closes nothing.
            destroy.call(source);
          }
          await records.return?.();
          return { done: true, value: undefined };
        };
        return {
          next: async () => {
            isRead = true;
            for (;;) {
              const step = await records.next();
              if (step.done === true) {
                return step;
              }
              let allowed: object[];
              try {
                allowed = await this.list([step.value]);
              } catch (e) {
                // The answer ends here; the source would stay open.
                await close();
                throw e;
              }
              if (allowed.length > 0) {
                return { done: false, value: allowed[0] };
              }
            }
          },
          return: close,
        };
      },
    };
  }
}

const authorizeDef = builtin(FQN.of('Authorize'), () =>
  securityMiddleware(
    defineInterceptor<AuthorizeSpec>({
      fqn: FQN.of('Authorize'),
      contexts: SECURED_CONTEXTS,
      targets: ['method'],
      inherit: 'override',
      tags: ['security'],
      validate: (spec) => {
        if (spec.action === '') {
          throw new DeveloperError(
            'leyyo.security.policy.no-action',
            '@Authorize needs an action',
            {
              hint: "@Authorize checks the handler's result for one action of the record's policy.",
              fix: "Name the action: @Authorize('read'), or @Authorize('read', { record: Order }) for plain objects whose output type names no record.",
            },
          );
        }
        if (typeof spec.record === 'string' && !isValidFqn(spec.record)) {
          throw new DeveloperError(
            'leyyo.security.policy.no-record',
            `@Authorize names the record ${spec.record}, which is no FQN`,
            {
              given: spec.record,
              hint: 'The record of @Authorize is a class, or the FQN of a class or of an interface DTO.',
              fix: "Name the record by its class, { record: Order }, or by its FQN: { record: 'velo.OrderDto' }.",
            },
          );
        }
      },
      callback: async (ctx: HandlerContext, spec: AuthorizeSpec, call: () => Promise<unknown>) => {
        const answer = await call();
        if (answer === undefined || answer === null) {
          return answer;
        }
        const check = new AnswerCheck(ctx, spec);
        const result = check.leaving(answer);
        if (result === undefined || result === null) {
          return result;
        }
        if (Array.isArray(result)) {
          return check.list(result);
        }
        if (isListEnvelope(result)) {
          refuseHidden(ctx, spec, result);
          // A filter after the read cannot correct `total` (other pages are not read), so the
          // answer says `more` instead; @AuthorizeQuery filters in the query and keeps `total`.
          const items = await check.list(result.items, true);
          return Object.assign(
            Object.create(Object.getPrototypeOf(result) as object | null),
            result,
            {
              items,
              pagination: uncounted(result.pagination, result.items.length),
            },
          ) as unknown;
        }
        if (result instanceof Set) {
          return check.set(result);
        }
        if (result instanceof Map) {
          return check.map(result);
        }
        if (typeof result === 'object' && Symbol.asyncIterator in result) {
          return check.stream(result as AsyncIterable<unknown>);
        }
        // The engine refuses values that are not objects.
        return check.one(result);
      },
    }),
  ),
);

/**
 * Checks the handler's result with its policy: a record must be allowed (403 otherwise), a list
 * is filtered (or denied as a whole with `list: 'deny'`), also a `Set`, the values of a `Map` and the
 * records of a stream, each when it is read. A list answer `{ items, pagination }`
 * is a list too: its `items` are checked and its `pagination` answers without `total`, with
 * `more` instead, since `total` would count the records the caller may not see and a filter
 * after the read cannot know the other pages. For an exact `total`, filter in the query with
 * `@AuthorizeQuery`. Only on routes that read (an HTTP `GET`, a GraphQL query, field or
 * subscription): the handler runs before the check, so on a route that writes the start fails;
 * check the record before the handler there with `@AuthorizeRecord`. Needs the subject
 * (`@LoadSubject`). A record is checked by its class; a plain object (an interface DTO, a row) by
 * the record its output type names (`@Output('velo.OrderDto[]')`, `Page<OrderDto>`, or the
 * signature in `types.json`), or by `record` of the options. `others` names the keys that hold no
 * record though what is in them looks like one, and the fields the handler vouches for.
 *
 * The records in the fields of a record are checked too, at any depth (`parent`, `children`, an
 * `owner` with a policy of its own, a field typed `unknown`), each by the policy of its own class,
 * for the same action. A denied one is dropped from a list, a set, a map or a dictionary, in a copy
 * of what holds it. One in a single field or a tuple takes out the nearest entry of a list above it,
 * also of the list of the answer: an order with a denied `owner` is dropped from the orders. With no
 * such entry (a single record), or with `list: 'deny'`, the answer is refused (403). What the output drops or hides is not checked.
 */
export const Authorize = authorizeDef.factory((action: string, options: AuthorizeOptions = {}) =>
  authorizeDef.decorate({ ...options, action }),
);

lifecycleExtensions.add({
  name: 'leyyo.security.policy',
  attach: (container) => {
    policy.verify(container);
    // The classes of a unit loaded after the start are checked before they serve.
    return catalog.onLoaded(({ classes }) => {
      policy.verify(undefined, classes);
    });
  },
});
