import {
  builtin,
  callScope,
  catalog,
  config,
  classOfNode,
  DeveloperError,
  developerWarnings,
  everyFieldVisible,
  fieldsOf,
  isDto,
  shapeClassOf,
  AUTH_SCHEME,
  GROUPS,
  Key,
  lifecycleExtensions,
  logger,
  PERMISSIONS,
  ROLES,
  registry,
  token,
  type AccessCaller,
  type InputWrite,
  type AnyClass,
  type DecoratorDef,
  type Token,
  type TypeNode,
} from '@leyyo/core';
import { facetResolution, facetsOf } from './facet-resolution.ts';
import { knownBasesOf } from './mapped-bases.ts';
import { permissionEvaluation, resourceOf, type PermissionScope } from './permission-evaluation.ts';
import { securityArea } from './security-area.ts';
import { SecurityProvider } from './security-provider.ts';
import { accessRule } from './stereotypes.ts';
import { FieldOperationItems, type FieldOperation } from './field-operation.ts';
import { FieldAccessDeniedError } from './errors/field-access-denied.error.ts';
import { SecurityConfig } from './config/security.config.ts';
import type { FieldAccessDefault } from './field-access-default.ts';
import { FQN } from './leyyo/namespace.ts';

/**
 * Field-level rules: who may see a field, and who may set, update or clear it. Policies decide
 * about a record; these decide about one field of it, by the caller's permissions, roles (both
 * from IAM) and user groups:
 *
 * ```ts
 * @Field('number')
 * @CanView({ permission: ['salary.read'], group: ['hr'] })
 * @CanSet({ role: ['hr-admin'] })
 * @CanUpdate({ permission: ['salary.write'] })
 * @DenyClear({ group: ['contractors'] })
 * salary?: number;
 * ```
 *
 * A field without a rule for an operation is open for it. A rule matches when the caller holds
 * any of its values; stacked allow rules must all match; a matching deny always wins. A permission
 * is decided by `permissionEvaluation`, as for `@HasPermission`: with the `@Resource` of the
 * class, `glo:<action>`, `this:<action>` and the evaluator a product sets.
 */

/** Values of a field rule; at least one list must have a value. */
export interface FieldAccessRule {
  readonly permission?: readonly string[];
  readonly role?: readonly string[];
  readonly group?: readonly string[];
}

function ruleDef(name: string): DecoratorDef<FieldAccessRule, 'field'> {
  return builtin(`leyyo.security.${name}`, () =>
    accessRule(
      registry.define<FieldAccessRule, 'field'>({
        fqn: `leyyo.security.${name}`,
        targets: ['field'],
        repeat: 'multiple',
        inherit: 'inherit',
        category: 'field',
        tags: ['security', 'field-access'],
        validate: (rule) => {
          // A `this:` permission needs the project group at start, as for `@HasPermission`.
          (rule.permission ?? []).forEach((v) => permissionEvaluation.resolve(v));
          const values = [...(rule.permission ?? []), ...(rule.role ?? []), ...(rule.group ?? [])];
          if (values.length === 0) {
            throw new DeveloperError(
              'leyyo.security.field-access.no-values',
              `@${name} needs a permission, a role or a group`,
              {
                decorator: name,
                hint: 'A field access rule lists who it applies to; with no permission, role or group it would match nobody.',
                fix: `Give @${name} at least one of them, e.g. @${name}({ permission: ['orders.edit'] }) or @${name}({ role: ['admin'] }).`,
              },
            );
          }
        },
      }),
    ),
  );
}

const capitalized = (op: FieldOperation): string => `${op[0]?.toUpperCase() ?? ''}${op.slice(1)}`;

const allowDefs = new Map(FieldOperationItems.map((op) => [op, ruleDef(`Can${capitalized(op)}`)]));
const denyDefs = new Map(FieldOperationItems.map((op) => [op, ruleDef(`Deny${capitalized(op)}`)]));

function factoryOf(def: DecoratorDef<FieldAccessRule, 'field'> | undefined) {
  if (def === undefined) {
    throw new DeveloperError('leyyo.security.field-access.unknown', 'Unknown field rule', {
      hint: 'Every field operation has its rule definition; a missing one is an internal error.',
      fix: 'This is a bug of leyyo; report it with the stack.',
    });
  }
  return def.factory((rule: FieldAccessRule) => def.decorate(rule));
}

/** Who may see the field; others get the response without it (no error). */
export const CanView = factoryOf(allowDefs.get('view'));
/** Who may give the field its first value (it was `undefined` or `null`). */
export const CanSet = factoryOf(allowDefs.get('set'));
/** Who may change a value the field already has. */
export const CanUpdate = factoryOf(allowDefs.get('update'));
/** Who may empty the field (`undefined` or `null`) when it has a value. */
export const CanClear = factoryOf(allowDefs.get('clear'));
/** Who may never see the field. */
export const DenyView = factoryOf(denyDefs.get('view'));
/** Who may never give the field its first value. */
export const DenySet = factoryOf(denyDefs.get('set'));
/** Who may never change the field's value. */
export const DenyUpdate = factoryOf(denyDefs.get('update'));
/** Who may never empty the field. */
export const DenyClear = factoryOf(denyDefs.get('clear'));

/** Options of `@FieldAccess`. */
export interface FieldAccessOptions {
  /**
   * What an operation of a field of the class without an allow rule for it is: `open`, or `deny`
   * until a `Can*` rule allows it (nvl-1017). A key field (`@Key`) stays open.
   */
  readonly default: FieldAccessDefault;
}

const fieldAccessDef = builtin(FQN.of('FieldAccess'), () =>
  registry.define<FieldAccessOptions, 'class'>({
    fqn: FQN.of('FieldAccess'),
    targets: ['class'],
    category: 'field',
    tags: ['field-access-default'],
  }),
);

/**
 * The default of the field rules of the class, over `SECURITY_FIELD_ACCESS_DEFAULT`:
 * `@FieldAccess({ default: 'deny' })` refuses every operation of a field that no `Can*` rule
 * allows, so a field added later (`creditCents`) is hidden and refused (403) until a rule allows
 * it; `{ default: 'open' }` opens a class again under an application that denies. A subclass and
 * a type made from the class (`PickType(Account, ...)`) take the default of the class unless they
 * say their own.
 */
export const FieldAccess = fieldAccessDef.factory((options: FieldAccessOptions) =>
  fieldAccessDef.decorate(options),
);

/** The rules of a field that has none. */
const NO_RULES: FieldRules = { allow: new Map(), deny: new Map() };

// Field rules cannot be put on a key (`@Key` of leyyo/core and its aliases).
registry.get(Key).conflicts(...allowDefs.values(), ...denyDefs.values());

/** The rules of one field, by operation. */
interface FieldRules {
  readonly allow: ReadonlyMap<FieldOperation, readonly FieldAccessRule[]>;
  readonly deny: ReadonlyMap<FieldOperation, readonly FieldAccessRule[]>;
  /** The `@Facet` of the field: data decides it too. */
  readonly facet?: string;
}

const log = logger.named(FQN.of('FieldAccess'));

/** The key the default deny answers throw for grants never loaded (`SecurityProvider`). */
const GRANTS_NOT_LOADED = 'leyyo.security.auth.grants-not-loaded';

/** Set in a call once a field was denied for grants never loaded, so the call warns once. */
const GRANTS_UNKNOWN_WARNED = token<boolean>('leyyo.security.FieldAccess.grantsUnknownWarned');

const isEmpty = (value: unknown): boolean => value === undefined || value === null;

/** The operations of a write. */
type WriteOperation = Exclude<FieldOperation, 'view'>;

/** How a field holds nested DTOs: one, a list of them, or a record of them by key. */
interface NestedOf {
  readonly cls: AnyClass;
  readonly holds: 'one' | 'list' | 'record';
}

/** The DTO class a type node names, when it names one (a class with fields, or a shape). */
function dtoOfNode(node: TypeNode): AnyClass | undefined {
  if (node.kind !== 'ref') {
    return undefined;
  }
  const cls = (classOfNode(node) as AnyClass | undefined) ?? shapeClassOf(node.name);
  return cls !== undefined && isDto(cls) ? cls : undefined;
}

/**
 * The nested DTOs of a field's type: `Address`, `Address[]` / `Array<Address>` / `List<Address>`,
 * `Record<string, Address>` / `Map<string, Address>`, each also with `| undefined` or `| null`;
 * `undefined` for any other type (a union of two DTOs is left to the class-level rules).
 */
function nestedOf(node: TypeNode): NestedOf | undefined {
  switch (node.kind) {
    case 'ref': {
      const one = dtoOfNode(node);
      if (one !== undefined) {
        return { cls: one, holds: 'one' };
      }
      const item = ['Array', 'List', 'Set'].includes(node.name)
        ? node.args[0]
        : ['Record', 'Map'].includes(node.name)
          ? node.args[1]
          : undefined;
      const cls = item === undefined ? undefined : dtoOfNode(item);
      if (cls === undefined) {
        return undefined;
      }
      return { cls, holds: ['Record', 'Map'].includes(node.name) ? 'record' : 'list' };
    }
    case 'array': {
      const cls = dtoOfNode(node.item);
      return cls === undefined ? undefined : { cls, holds: 'list' };
    }
    case 'union': {
      const members = node.items.filter(
        (i) =>
          !(i.kind === 'literal' && i.value === null) &&
          !(i.kind === 'ref' && ['undefined', 'null'].includes(i.name)),
      );
      return members.length === 1 && members[0] !== undefined ? nestedOf(members[0]) : undefined;
    }
    case 'literal':
    case 'tuple':
    case 'intersection':
      return undefined;
  }
}

/** A value as an object of fields; `{}` for an empty value or one that is no object. */
const fieldsOfValue = (value: unknown): Readonly<Record<string, unknown>> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Readonly<Record<string, unknown>>)
    : {};

/** The entries of a list (an array or a Set) or a record of nested values, by index or by key. */
function entriesOf(value: unknown, holds: 'list' | 'record'): ReadonlyMap<string, unknown> {
  if (holds === 'list') {
    // A Set<Dto> is a list too: its elements by their order, like an array's, so their field rules
    // are checked whether the value came as an array or already as a Set.
    const items: readonly unknown[] = Array.isArray(value)
      ? value
      : value instanceof Set
        ? [...(value as Set<unknown>)]
        : [];
    return new Map(items.map((v, index) => [String(index), v]));
  }
  if (value instanceof Map) {
    return new Map([...value].map(([key, v]) => [String(key), v]));
  }
  return new Map(Object.entries(fieldsOfValue(value)));
}

/**
 * Two field values are the same: equal, or deeply equal for objects and lists, whatever the order
 * of the keys. Lists keep their order; dates compare their time; a key whose value is `undefined`
 * counts as missing (as in JSON); a cycle is never the same.
 */
function isSame(a: unknown, b: unknown, path: readonly object[] = []): boolean {
  if (Object.is(a, b)) {
    return true;
  }
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) {
    return false;
  }
  if (path.includes(a)) {
    return false;
  }
  if (a instanceof Date || b instanceof Date) {
    return a instanceof Date && b instanceof Date && Object.is(a.getTime(), b.getTime());
  }
  const inner = [...path, a];
  // A Set or a Map has no own keys, so as plain objects any two would look the same: compared by
  // their elements (entries) in order instead.
  for (const Kind of [Set, Map] as const) {
    if (a instanceof Kind || b instanceof Kind) {
      return a instanceof Kind && b instanceof Kind && isSame([...a], [...b], inner);
    }
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((v, index) => isSame(v, b[index], inner))
    );
  }
  const left = a as Readonly<Record<string, unknown>>;
  const right = b as Readonly<Record<string, unknown>>;
  const keysOf = (o: Readonly<Record<string, unknown>>): string[] =>
    Object.keys(o).filter((k) => o[k] !== undefined);
  const keys = keysOf(left);
  return (
    keys.length === keysOf(right).length &&
    keys.every((k) => Object.hasOwn(right, k) && isSame(left[k], right[k], inner))
  );
}
/** Reads and applies the field rules of DTO and record classes. */
export interface FieldAccessEngine {
  /**
   * The rules of every field of the class that has some, by field name; read again when the
   * registry changed, so rules loaded later are seen.
   */
  rulesOf(cls: AnyClass): ReadonlyMap<string, FieldRules>;
  /**
   * Warns at start of the fields nobody decided about: a class with field rules whose other fields
   * have none is open for them, so a field added later is written and seen by everybody
   * (`leyyo.security.field.unruled`, one warning per class with the names). A class (or one
   * it was made from) that says its default with `@FieldAccess`, `open` or `deny`, is not asked
   * about, nor one under `SECURITY_FIELD_ACCESS_DEFAULT=deny`; keys and path fields are left out.
   * With `classes`, those only (a unit loaded after the start, `catalog.onLoaded`).
   */
  warnUnruled(classes?: readonly AnyClass[]): void;
  /** Whether the caller may see the field. */
  canView(cls: AnyClass, field: string, caller?: AccessCaller): boolean;
  /**
   * Whether the caller may see each field of the class, the rules read once; the output
   * pipeline uses it for every DTO instance it copies.
   */
  viewerOf(cls: AnyClass, caller?: AccessCaller): (field: string) => boolean;
  /** Whether the field has view rules, so it may be left out for some callers. */
  mayHide(cls: AnyClass, field: string): boolean;
  /**
   * The operation a change of a field is: `set` (it was empty), `update` (it had another value),
   * `clear` (it becomes empty), or none when the value stays.
   */
  operationOf(previous: unknown, next: unknown): WriteOperation | undefined;
  /**
   * The fields of `input` the caller may not write, given the record as it is now (`undefined`
   * when it is created, so every field counts as empty). Fields not in `input` do not change.
   * A field that holds nested DTOs (`Address`, `Address[]`, `Record<string, Address>`) is checked
   * inside too, against the rules of the nested class: a nested value is written whole, so a
   * nested field missing from it is cleared, an element of a list is compared with the one at its
   * index, an entry of a record with the one of its key. A denied nested field is named by its
   * path: `lead.salary`, `members.1.salary`, `branches.izmir.salary`.
   */
  check(
    cls: AnyClass,
    previous: object | undefined,
    input: object,
    caller?: AccessCaller,
  ): readonly string[];
  /**
   * The fields of a handler's input the caller may not write, judged by `write` alone, without
   * the record (common-1726): on `create` every field given a value is set; on `change` a field
   * given a value is updated and one given `null` is cleared (a `null` on a field whose type has no
   * `| null` is dropped as left out by the input pipeline before). Nested DTOs are checked the same
   * way inside. A field without a rule stays open; the store that writes the record checks the
   * precise change again with `check`.
   */
  checkInput(
    cls: AnyClass,
    input: object,
    write: InputWrite,
    caller?: AccessCaller,
  ): readonly string[];
  /**
   * Like `checkInput`, but throws when a field may not be written.
   * @throws {FieldAccessDeniedError} 403 with the names of the denied fields.
   */
  authorizeInput(cls: AnyClass, input: object, write: InputWrite, caller?: AccessCaller): void;
  /**
   * Like `check`, but throws when a field may not be written.
   * @throws {FieldAccessDeniedError} 403 with the names of the denied fields.
   */
  authorize(
    cls: AnyClass,
    previous: object | undefined,
    input: object,
    caller?: AccessCaller,
  ): void;
}

/** What is read of a class once, until the registry changes. */
interface KeptClass {
  readonly version: number;
  readonly rules: ReadonlyMap<string, FieldRules>;
  /** The default `@FieldAccess` of the class says; `undefined` when it says none. */
  readonly ownDefault: FieldAccessDefault | undefined;
}

class FieldAccessEngineImpl implements FieldAccessEngine {
  private readonly _kept = new WeakMap<AnyClass, KeptClass>();

  rulesOf(cls: AnyClass): ReadonlyMap<string, FieldRules> {
    return this._keptOf(cls).rules;
  }

  /**
   * The rules and the default of a class: every answer and every input asks them, so they are read
   * again only when the registry changed (a rule loaded later raises its version; common-1892).
   */
  private _keptOf(cls: AnyClass): KeptClass {
    const version = registry.$leyyo.version();
    const kept = this._kept.get(cls);
    if (kept?.version === version) {
      return kept;
    }
    const own = registry
      .decoratorsOf(cls, { def: fieldAccessDef })
      .find((e) => e.member === undefined);
    const read: KeptClass = {
      version,
      rules: this._readRules(cls),
      ownDefault: (own?.options as FieldAccessOptions | undefined)?.default,
    };
    this._kept.set(cls, read);
    return read;
  }

  private _readRules(cls: AnyClass): ReadonlyMap<string, FieldRules> {
    const rules = new Map<
      string,
      {
        allow: Map<FieldOperation, FieldAccessRule[]>;
        deny: Map<FieldOperation, FieldAccessRule[]>;
        facet?: string;
      }
    >();
    for (const entry of registry.decoratorsOf(cls, { tags: ['field-access'] })) {
      if (entry.member === undefined) {
        continue;
      }
      const field = rules.get(entry.member) ?? {
        allow: new Map<FieldOperation, FieldAccessRule[]>(),
        deny: new Map<FieldOperation, FieldAccessRule[]>(),
      };
      for (const op of FieldOperationItems) {
        const allow = allowDefs.get(op);
        const deny = denyDefs.get(op);
        const target =
          allow !== undefined && entry.def.isA(allow)
            ? field.allow
            : deny !== undefined && entry.def.isA(deny)
              ? field.deny
              : undefined;
        if (target !== undefined) {
          target.set(op, [...(target.get(op) ?? []), entry.options as FieldAccessRule]);
        }
      }
      rules.set(entry.member, field);
    }
    for (const [member, facet] of facetsOf(cls)) {
      const field = rules.get(member) ?? {
        allow: new Map<FieldOperation, FieldAccessRule[]>(),
        deny: new Map<FieldOperation, FieldAccessRule[]>(),
      };
      rules.set(member, { ...field, facet });
    }
    return rules;
  }

  warnUnruled(classes?: readonly AnyClass[]): void {
    const guarded = new Set(
      [...allowDefs.values(), ...denyDefs.values()].flatMap((def) =>
        securityArea.classesOf(def, classes),
      ),
    );
    for (const cls of guarded) {
      const fields = this._unruledOf(cls);
      if (fields.length === 0) {
        continue;
      }
      const names = fields.join(', ');
      developerWarnings.warn(
        'leyyo.security.field.unruled',
        `${cls.name} has field rules, but none for ${names}: everybody may see and write ${fields.length === 1 ? 'it' : 'them'}`,
        {
          target: cls.name,
          fields,
          hint: 'A field without a rule is open for every operation, so a field added later is seen and written by every caller until somebody thinks of a rule. The class says its default when it is meant.',
          fix: `Put @FieldAccess({ default: 'deny' }) on ${cls.name} and a Can* rule on each field that callers use (SECURITY_FIELD_ACCESS_DEFAULT=deny does it for every class), or @FieldAccess({ default: 'open' }) when the other fields are open on purpose.`,
        },
        { cls },
      );
    }
  }

  canView(cls: AnyClass, field: string, caller?: AccessCaller): boolean {
    return this.viewerOf(cls, caller)(field);
  }

  viewerOf(cls: AnyClass, caller?: AccessCaller): (field: string) => boolean {
    const rules = this.rulesOf(cls);
    const isDenied = this._deniedByDefault(cls);
    if (rules.size === 0 && isDenied === undefined) {
      return everyFieldVisible;
    }
    const keys = isDenied === undefined ? undefined : this._keysOf(cls);
    const who = this._scopeOf(caller);
    return (field) => {
      const fieldRules = rules.get(field);
      // A key or a path field is exempt from the default deny only; its own rules still hold.
      const isDeny = isDenied?.(field) === true && keys?.has(field) !== true;
      return fieldRules === undefined
        ? !isDeny
        : this._allows(cls, field, fieldRules, 'view', who, isDeny);
    };
  }

  mayHide(cls: AnyClass, field: string): boolean {
    const rules = this.rulesOf(cls).get(field);
    if (this._deniedByDefault(cls)?.(field) === true && !this._keysOf(cls).has(field)) {
      return true;
    }
    return (
      rules !== undefined &&
      (rules.facet !== undefined || rules.allow.has('view') || rules.deny.has('view'))
    );
  }

  operationOf(previous: unknown, next: unknown): Exclude<FieldOperation, 'view'> | undefined {
    if (isEmpty(next)) {
      return isEmpty(previous) ? undefined : 'clear';
    }
    if (isEmpty(previous)) {
      return 'set';
    }
    return isSame(previous, next) ? undefined : 'update';
  }

  check(
    cls: AnyClass,
    previous: object | undefined,
    input: object,
    caller?: AccessCaller,
  ): readonly string[] {
    const denied: string[] = [];
    this._check(
      cls,
      fieldsOfValue(previous),
      fieldsOfValue(input),
      {
        who: this._scopeOf(caller),
        isPatch: true,
        path: '',
        seen: new Set(),
        opOf: (previous, next) => this.operationOf(previous, next),
      },
      denied,
    );
    return denied;
  }

  checkInput(
    cls: AnyClass,
    input: object,
    write: InputWrite,
    caller?: AccessCaller,
  ): readonly string[] {
    const denied: string[] = [];
    const opOf = (_previous: unknown, next: unknown): WriteOperation | undefined =>
      write === 'create' ? (isEmpty(next) ? undefined : 'set') : isEmpty(next) ? 'clear' : 'update';
    this._check(
      cls,
      {},
      fieldsOfValue(input),
      { who: this._scopeOf(caller), isPatch: true, path: '', seen: new Set(), opOf },
      denied,
    );
    return denied;
  }

  authorizeInput(cls: AnyClass, input: object, write: InputWrite, caller?: AccessCaller): void {
    const denied = this.checkInput(cls, input, write, caller);
    if (denied.length > 0) {
      throw new FieldAccessDeniedError({ fields: denied });
    }
  }

  /**
   * Checks the fields of one object: the top-level input as a patch (only its own keys change),
   * a nested object as a whole (every key of either side).
   */
  private _check(
    cls: AnyClass,
    before: Readonly<Record<string, unknown>>,
    after: Readonly<Record<string, unknown>>,
    at: {
      readonly who: PermissionScope;
      readonly isPatch: boolean;
      readonly path: string;
      readonly seen: Set<object>;
      readonly opOf: (previous: unknown, next: unknown) => WriteOperation | undefined;
    },
    denied: string[],
  ): void {
    // A value met twice on the way (a cycle in the input) is checked once.
    if (at.seen.has(after)) {
      return;
    }
    at.seen.add(after);
    const isWritten = (field: string): boolean =>
      Object.hasOwn(after, field) || (!at.isPatch && Object.hasOwn(before, field));
    const rules = this.rulesOf(cls);
    const isDenied = this._deniedByDefault(cls);
    // Under a deny default every written field is checked, those without a rule too.
    const fields =
      isDenied !== undefined
        ? new Set([
            ...rules.keys(),
            ...Object.keys(after),
            ...(at.isPatch ? [] : Object.keys(before)),
          ])
        : rules.keys();
    const keys = isDenied === undefined ? undefined : this._keysOf(cls);
    for (const field of fields) {
      if (!isWritten(field)) {
        continue;
      }
      const op = at.opOf(before[field], after[field]);
      if (
        op !== undefined &&
        !this._allows(
          cls,
          field,
          rules.get(field) ?? NO_RULES,
          op,
          at.who,
          // A key or a path field is exempt from the default deny only; its own rules still hold.
          isDenied?.(field) === true && keys?.has(field) !== true,
        )
      ) {
        denied.push(`${at.path}${field}`);
      }
    }
    if (!isDto(cls)) {
      return;
    }
    for (const spec of fieldsOf(cls)) {
      const nested = nestedOf(spec.node);
      if (nested === undefined || !isWritten(spec.name)) {
        continue;
      }
      const prev = before[spec.name];
      const next = after[spec.name];
      if (isSame(prev, next)) {
        continue;
      }
      const inner = { ...at, isPatch: false };
      if (nested.holds === 'one') {
        this._check(
          nested.cls,
          fieldsOfValue(prev),
          fieldsOfValue(next),
          { ...inner, path: `${at.path}${spec.name}.` },
          denied,
        );
        continue;
      }
      const prevItems = entriesOf(prev, nested.holds);
      const nextItems = entriesOf(next, nested.holds);
      for (const key of new Set([...prevItems.keys(), ...nextItems.keys()])) {
        this._check(
          nested.cls,
          fieldsOfValue(prevItems.get(key)),
          fieldsOfValue(nextItems.get(key)),
          { ...inner, path: `${at.path}${spec.name}.${key}.` },
          denied,
        );
      }
    }
  }

  authorize(
    cls: AnyClass,
    previous: object | undefined,
    input: object,
    caller?: AccessCaller,
  ): void {
    const denied = this.check(cls, previous, input, caller);
    if (denied.length > 0) {
      throw new FieldAccessDeniedError({ fields: denied });
    }
  }

  /**
   * The resource the permissions of a field are about: the class's own `@Resource`, else that of the
   * class it was made from, where the rules of the field were written. The rules come along without
   * the decorators of their class, and a deny rule asked on no resource would match nobody.
   */
  private _resourceOf(cls: AnyClass, field: string): string | undefined {
    // Each once: the records of types.json may extend each other in a circle.
    const seen = new Set([cls]);
    for (const current of seen) {
      const resource = resourceOf(current);
      if (resource !== undefined) {
        return resource;
      }
      knownBasesOf(current)
        .filter((base) => this.rulesOf(base).has(field))
        .forEach((base) => seen.add(base));
    }
    return undefined;
  }

  private _allows(
    cls: AnyClass,
    field: string,
    rules: FieldRules,
    op: FieldOperation,
    caller: PermissionScope,
    isDeny = false,
  ): boolean {
    const resource = this._resourceOf(cls, field);
    if (rules.facet !== undefined) {
      const scope = callScope();
      const isOpen = facetResolution.allows({
        facet: rules.facet,
        operation: op,
        cls,
        resource,
        scope: scope?.isActive === true ? scope : { find: () => undefined },
      });
      if (!isOpen) {
        return false;
      }
    }
    // As the rules of the endpoints decide them: the provider's answers, its defaults without one.
    const security = securityArea.find() ?? SecurityProvider.prototype;
    const holds = (rule: FieldAccessRule, isDeny: boolean): boolean =>
      (rule.permission ?? []).some((v) =>
        isDeny
          ? permissionEvaluation.denies(v, resource, caller)
          : permissionEvaluation.allows(v, resource, caller),
      ) ||
      (rule.role !== undefined &&
        (isDeny ? security.denyRole(rule.role, caller) : security.hasRole(rule.role, caller))) ||
      (rule.group !== undefined &&
        (isDeny ? security.denyGroup(rule.group, caller) : security.hasGroup(rule.group, caller)));
    if ((rules.deny.get(op) ?? []).some((r) => this._denies(() => holds(r, true), caller))) {
      return false;
    }
    const allow = rules.allow.get(op) ?? [];
    if (allow.length === 0) {
      // Under a deny default only an allow rule or a facet (data decides it) opens the field.
      return !isDeny || rules.facet !== undefined;
    }
    return allow.every((r) => holds(r, false));
  }

  /**
   * Which fields of the class are denied without an allow rule; `undefined` when none is. The
   * default is the class's `@FieldAccess` (its own, else its parent's), else that of the classes it
   * was made from (`PickType(Account, ...)`), else `SECURITY_FIELD_ACCESS_DEFAULT`. Of several such
   * classes a field follows the ones that have it; a field none of them has is denied when one of
   * them denies, as in a subclass of it.
   */
  private _deniedByDefault(cls: AnyClass): ((field: string) => boolean) | undefined {
    const isDeny = this._defaultsOf(cls);
    if (typeof isDeny === 'boolean') {
      return isDeny ? () => true : undefined;
    }
    return isDeny;
  }

  /**
   * The fields of a guarded class that no rule names, without the keys, the path fields and those a
   * guarded parent is already asked about; none when the default is said or denies.
   */
  private _unruledOf(cls: AnyClass): readonly string[] {
    if (this._deniedByDefault(cls) !== undefined || this._saysDefault(cls)) {
      return [];
    }
    const rules = this.rulesOf(cls);
    const keys = this._keysOf(cls);
    const parent: unknown = Object.getPrototypeOf(cls);
    const parents = [
      ...knownBasesOf(cls),
      ...(typeof parent === 'function' && parent !== Function.prototype
        ? [parent as AnyClass]
        : []),
    ];
    const ofParents = new Set(
      parents
        .filter((base) => this.rulesOf(base).size > 0)
        .flatMap((base) => fieldsOf(base).map((f) => f.name)),
    );
    return fieldsOf(cls)
      .map((f) => f.name)
      .filter((name) => !rules.has(name) && !keys.has(name) && !ofParents.has(name));
  }

  /** Whether the class, or one it was made from, says its default with `@FieldAccess`. */
  private _saysDefault(cls: AnyClass): boolean {
    // Each once: the records of types.json may extend each other in a circle.
    const seen = new Set([cls]);
    for (const current of seen) {
      if (this._keptOf(current).ownDefault !== undefined) {
        return true;
      }
      knownBasesOf(current).forEach((base) => seen.add(base));
    }
    return false;
  }

  private _defaultsOf(
    cls: AnyClass,
    seen: ReadonlySet<AnyClass> = new Set(),
  ): boolean | ((field: string) => boolean) {
    const own = this._keptOf(cls).ownDefault;
    if (own !== undefined) {
      return own === 'deny';
    }
    const known = knownBasesOf(cls);
    if (known.length === 0) {
      return this._isDenyConfigured();
    }
    const inner = new Set([...seen, cls]);
    const bases = known
      // Each once: the records of types.json may extend each other in a circle.
      .filter((base) => !inner.has(base))
      .map((base) => ({ base, isDeny: this._defaultsOf(base, inner) }));
    const [first] = bases;
    if (first === undefined) {
      return this._isDenyConfigured();
    }
    if (typeof first.isDeny === 'boolean' && bases.every((b) => b.isDeny === first.isDeny)) {
      return first.isDeny;
    }
    const denies = (isDeny: boolean | ((field: string) => boolean), field: string): boolean =>
      typeof isDeny === 'boolean' ? isDeny : isDeny(field);
    return (field) => {
      const holders = bases.filter((b) => fieldsOf(b.base).some((f) => f.name === field));
      return (holders.length > 0 ? holders : bases).some((b) => denies(b.isDeny, field));
    };
  }

  /** Whether the application denies by default; read on every question, as the setting may change. */
  private _isDenyConfigured(): boolean {
    return config.isLoaded && config.get(SecurityConfig).fieldAccessDefault === 'deny';
  }

  /**
   * The fields the default deny never refuses: the keys of the class (`@Key` and the decorators
   * tagged `key`) and the fields read from the path of the route (`@Path` of `@leyyo/common-http`,
   * a source tagged `http-source` with `source: 'path'`). A path field is the address of the
   * record, not a value the caller writes: under deny the id of `PATCH /customers/:id` would
   * refuse every change (nvl-1017).
   */
  private _keysOf(cls: AnyClass): ReadonlySet<string> {
    const keys = registry
      .decoratorsOf(cls, { tags: ['key'] })
      .flatMap((e) => (e.member === undefined ? [] : [e.member]));
    const paths = registry
      .decoratorsOf(cls, { tags: ['http-source'] })
      .filter((e) => (e.options as { readonly source?: unknown } | undefined)?.source === 'path')
      .flatMap((e) => (e.member === undefined ? [] : [e.member]));
    return new Set([...keys, ...paths]);
  }

  /**
   * Whether a deny rule matches. Grants never loaded for an authenticated caller (the default
   * deny answers throw `grants-not-loaded`, as the endpoint rules do) deny the field: hidden on
   * read, refused (403) on write, so a public page stays up while IAM is down and a deny never
   * passes because nothing was read. The call warns once, with the caller's id and no grants.
   */
  private _denies(matches: () => boolean, caller: PermissionScope): boolean {
    try {
      return matches();
    } catch (e) {
      if (!(e instanceof DeveloperError) || e.code !== GRANTS_NOT_LOADED) {
        throw e;
      }
      this._warnGrantsUnknown(caller, e);
      return true;
    }
  }

  /** Warns once per call that fields were denied for grants never loaded. */
  private _warnGrantsUnknown(caller: PermissionScope, e: DeveloperError): void {
    const scope = callScope();
    if (scope?.isActive === true) {
      if (scope.find(GRANTS_UNKNOWN_WARNED) === true) {
        return;
      }
      scope.set(GRANTS_UNKNOWN_WARNED, true);
    }
    // No personal id: the log writers mask a subject anyway; the correlation id ties the line to
    // the call, and the scheme says which provider left the grants out.
    log.warn('grants of the caller not loaded; fields with a deny rule are denied', {
      scheme: caller.find(AUTH_SCHEME),
      rule: e.params['rule'],
      list: e.params['list'],
    });
  }

  /**
   * What the rules read about the caller: the active call, so an evaluator reads what it needs
   * from it (the claims, an IAM snapshot, the scheme); a given caller answers `PERMISSIONS`,
   * `ROLES` and `GROUPS` over it. leyyo/core always gives the caller of the call (`fieldGuard`),
   * so answering only the grants would hide every other token from a provider and let a deny
   * rule that reads one pass. Outside a call a given caller is all there is; nothing without one.
   */
  private _scopeOf(caller: AccessCaller | undefined): PermissionScope {
    const scope = callScope();
    const call: PermissionScope = scope?.isActive === true ? scope : { find: () => undefined };
    if (caller === undefined) {
      return call;
    }
    const grants = new Map<Token<unknown>, unknown>([
      [PERMISSIONS, caller.permissions],
      [ROLES, caller.roles],
      [GROUPS, caller.groups],
    ]);
    // The call's own caller (leyyo/core passes its three lists as they are) reads the rest of the
    // call too: the claims, the scheme, an IAM snapshot. A caller given for another viewer is
    // judged by its own grants only, never by the person of the running call.
    const isOwn = [...grants].every(([token, value]) => Object.is(call.find(token), value));
    return {
      find: <T>(token: Token<T>) =>
        grants.has(token)
          ? (grants.get(token) as T | undefined)
          : isOwn
            ? call.find(token)
            : undefined,
    };
  }
}

/** The field rules of the process. */
export const fieldAccess: FieldAccessEngine = new FieldAccessEngineImpl();

// At start, and for the classes of a unit loaded later: the fields of a guarded class that no rule
// names are told of once, before somebody writes one of them (security-387).
lifecycleExtensions.add({
  name: FQN.of('FieldAccess'),
  attach: () => {
    fieldAccess.warnUnruled();
    return catalog.onLoaded(({ classes }) => {
      fieldAccess.warnUnruled(classes);
    });
  },
});
