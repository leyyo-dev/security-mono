import {
  builtin,
  callScope,
  catalog,
  classOfNode,
  container as globalContainer,
  defineCheck,
  defineInterceptor,
  DeveloperError,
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

const policyDef = builtin('leyyo.security.Policy', () =>
  registry.define<PolicyRecord, 'class'>({
    fqn: 'leyyo.security.Policy',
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

/** The class of a type node that names one: a class with the FQN, or the class of the shape. */
function classOfName(node: TypeNode): AnyClass | undefined {
  return node.kind === 'ref' ? classOfNode(node) : undefined;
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
      hint: 'A record named by its FQN is a class with that FQN or an interface DTO whose record is in types.json (written by leyyo gen).',
      fix: `Check the spelling of ${fqn}; for an interface DTO run leyyo gen so types.json has its record.`,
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

const log = logger.named('leyyo.security.Policy');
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

const loadSubjectDef = builtin('leyyo.security.LoadSubject', () =>
  securityMiddleware(
    defineCheck({
      fqn: 'leyyo.security.LoadSubject',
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
   * A list result: `filter` (default) drops the records the caller may not see, `deny` answers
   * 403 when one of them is denied.
   */
  readonly list?: 'filter' | 'deny';
  /**
   * The record class (or the FQN of a class or of an interface DTO), when the handler returns
   * plain objects and its output type names no record with a policy.
   */
  readonly record?: PolicyRecord;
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

/** The records of a list the caller may see (`filter`), or all of them, or a 403 (`deny`). */
async function authorizeList(
  view: PolicyView<object>,
  spec: AuthorizeSpec,
  records: readonly object[],
  subject: PolicySubject | undefined,
): Promise<object[]> {
  if ((spec.list ?? 'filter') === 'filter') {
    return view.filter(spec.action, records, subject);
  }
  for (const record of records) {
    await view.authorize(spec.action, record, subject);
  }
  return [...records];
}

/** The output type of each handler that `@Authorize` read, by host class and method. */
const outputNodes = new WeakMap<AnyClass, Map<string, TypeNode | null>>();

/**
 * The output type of a handler: its `@Output`, or the signature `leyyo gen` recorded in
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

/** Whether the record is a plain object (a row, an interface DTO), not an instance of a class. */
function isPlain(record: object): boolean {
  const proto = Object.getPrototypeOf(record) as object | null;
  return proto === null || proto === Object.prototype;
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

const authorizeDef = builtin('leyyo.security.Authorize', () =>
  securityMiddleware(
    defineInterceptor<AuthorizeSpec>({
      fqn: 'leyyo.security.Authorize',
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
        const result = await call();
        if (result === undefined || result === null) {
          return result;
        }
        // The engine refuses values that are not objects.
        const view = authorizeViewOf(ctx, spec);
        const subject = ctx.find(SUBJECT);
        if (Array.isArray(result)) {
          return authorizeList(view, spec, result as unknown[] as object[], subject);
        }
        if (isListEnvelope(result)) {
          // A filter after the read cannot correct `total` (other pages are not read), so the
          // answer says `more` instead; @AuthorizeQuery filters in the query and keeps `total`.
          const items = await authorizeList(view, spec, result.items as object[], subject);
          return Object.assign(
            Object.create(Object.getPrototypeOf(result) as object | null),
            result,
            {
              items,
              pagination: uncounted(result.pagination, result.items.length),
            },
          ) as unknown;
        }
        await view.authorize(spec.action, result, subject);
        return result;
      },
    }),
  ),
);

/**
 * Checks the handler's result with its policy: a record must be allowed (403 otherwise), a list
 * is filtered (or denied as a whole with `list: 'deny'`). A list answer `{ items, pagination }`
 * is a list too: its `items` are checked and its `pagination` answers without `total`, with
 * `more` instead, since `total` would count the records the caller may not see and a filter
 * after the read cannot know the other pages. For an exact `total`, filter in the query with
 * `@AuthorizeQuery`. Only on routes that read (an HTTP `GET`, a GraphQL query, field or
 * subscription): the handler runs before the check, so on a route that writes the start fails;
 * check the record before the handler there with `@AuthorizeRecord`. Needs the subject
 * (`@LoadSubject`). A record is checked by its class; a plain object (an interface DTO, a row) by
 * the record its output type names (`@Output('velo.OrderDto[]')`, `Page<OrderDto>`, or the
 * signature in `types.json`), or by `record` of the options.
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
