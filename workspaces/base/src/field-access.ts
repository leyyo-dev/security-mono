import {
  builtin,
  callScope,
  DeveloperError,
  ErrorDef,
  GROUPS,
  Key,
  PERMISSIONS,
  ROLES,
  ForbiddenError,
  registry,
  type AccessCaller,
  type AnyClass,
  type DecoratorDef,
  type Token,
} from '@leyyo/core';
import { facetResolution, facetsOf } from './facet-resolution.ts';
import { permissionEvaluation, resourceOf, type PermissionScope } from './permission-evaluation.ts';
import { accessRule } from './stereotypes.ts';
import { FieldOperationItems, type FieldOperation } from './field-operation.ts';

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

/** The caller may not write some fields of the input; only the field names are given. */
@ErrorDef({
  message: 'Not allowed to change {{fields}}',
  status: 403,
  group: 'security',
  fqn: 'leyyo.security.FieldAccessDeniedError',
})
export class FieldAccessDeniedError extends ForbiddenError {}

function ruleDef(name: string): DecoratorDef<FieldAccessRule> {
  return builtin(`leyyo.security.${name}`, () =>
    accessRule(
      registry.define<FieldAccessRule>({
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

function factoryOf(def: DecoratorDef<FieldAccessRule> | undefined) {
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

// Field rules cannot be put on a key (`@Key` of leyyo/core and its aliases).
registry.get(Key).conflicts(...allowDefs.values(), ...denyDefs.values());

/** The rules of one field, by operation. */
interface FieldRules {
  readonly allow: ReadonlyMap<FieldOperation, readonly FieldAccessRule[]>;
  readonly deny: ReadonlyMap<FieldOperation, readonly FieldAccessRule[]>;
  /** The `@Facet` of the field: data decides it too. */
  readonly facet?: string;
}

const isEmpty = (value: unknown): boolean => value === undefined || value === null;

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
export class FieldAccessEngine {
  /**
   * The rules of every field of the class that has some, by field name. Read on every call, so
   * rules loaded later are seen.
   */
  rulesOf(cls: AnyClass): ReadonlyMap<string, FieldRules> {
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

  /** Whether the caller may see the field. */
  canView(cls: AnyClass, field: string, caller?: AccessCaller): boolean {
    return this.viewerOf(cls, caller)(field);
  }

  /**
   * Whether the caller may see each field of the class, the rules read once; the output
   * pipeline uses it for every DTO instance it copies.
   */
  viewerOf(cls: AnyClass, caller?: AccessCaller): (field: string) => boolean {
    const rules = this.rulesOf(cls);
    if (rules.size === 0) {
      return () => true;
    }
    const who = this._scopeOf(caller);
    return (field) => {
      const fieldRules = rules.get(field);
      return fieldRules === undefined || this._allows(cls, fieldRules, 'view', who);
    };
  }

  /** Whether the field has view rules, so it may be left out for some callers. */
  mayHide(cls: AnyClass, field: string): boolean {
    const rules = this.rulesOf(cls).get(field);
    return (
      rules !== undefined &&
      (rules.facet !== undefined || rules.allow.has('view') || rules.deny.has('view'))
    );
  }

  /**
   * The operation a change of a field is: `set` (it was empty), `update` (it had another value),
   * `clear` (it becomes empty), or none when the value stays.
   */
  operationOf(previous: unknown, next: unknown): Exclude<FieldOperation, 'view'> | undefined {
    if (isEmpty(next)) {
      return isEmpty(previous) ? undefined : 'clear';
    }
    if (isEmpty(previous)) {
      return 'set';
    }
    return isSame(previous, next) ? undefined : 'update';
  }

  /**
   * The fields of `input` the caller may not write, given the record as it is now (`undefined`
   * when it is created, so every field counts as empty). Fields not in `input` do not change.
   */
  check(
    cls: AnyClass,
    previous: object | undefined,
    input: object,
    caller?: AccessCaller,
  ): readonly string[] {
    const rules = this.rulesOf(cls);
    if (rules.size === 0) {
      return [];
    }
    const who = this._scopeOf(caller);
    const before = (previous ?? {}) as Readonly<Record<string, unknown>>;
    const after = input as Readonly<Record<string, unknown>>;
    const denied: string[] = [];
    for (const [field, fieldRules] of rules) {
      if (!Object.hasOwn(after, field)) {
        continue;
      }
      const op = this.operationOf(before[field], after[field]);
      if (op !== undefined && !this._allows(cls, fieldRules, op, who)) {
        denied.push(field);
      }
    }
    return denied;
  }

  /**
   * Like `check`, but throws when a field may not be written.
   * @throws {FieldAccessDeniedError} 403 with the names of the denied fields.
   */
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

  private _allows(
    cls: AnyClass,
    rules: FieldRules,
    op: FieldOperation,
    caller: PermissionScope,
  ): boolean {
    if (rules.facet !== undefined) {
      const scope = callScope();
      const isOpen = facetResolution.allows({
        facet: rules.facet,
        operation: op,
        cls,
        resource: resourceOf(cls),
        scope: scope?.isActive === true ? scope : { find: () => undefined },
      });
      if (!isOpen) {
        return false;
      }
    }
    const resource = resourceOf(cls);
    const roles = caller.find(ROLES) ?? [];
    const groups = caller.find(GROUPS) ?? [];
    // Permissions as `@HasPermission` decides them; roles and groups are names.
    const matches = (rule: FieldAccessRule): boolean =>
      (rule.permission ?? []).some((v) => permissionEvaluation.allows(v, resource, caller)) ||
      (rule.role ?? []).some((v) => roles.includes(v)) ||
      (rule.group ?? []).some((v) => groups.includes(v));
    if ((rules.deny.get(op) ?? []).some(matches)) {
      return false;
    }
    return (rules.allow.get(op) ?? []).every(matches);
  }

  /**
   * What the rules read about the caller: the given caller (its permissions, roles and groups),
   * else the active call, so an evaluator reads what it needs from it; nothing outside a call.
   */
  private _scopeOf(caller: AccessCaller | undefined): PermissionScope {
    if (caller === undefined) {
      const scope = callScope();
      return scope?.isActive === true ? scope : { find: () => undefined };
    }
    const values = new Map<Token<unknown>, unknown>([
      [PERMISSIONS, caller.permissions],
      [ROLES, caller.roles],
      [GROUPS, caller.groups],
    ]);
    return { find: <T>(token: Token<T>) => values.get(token) as T | undefined };
  }
}

/** The field rules of the process. */
export const fieldAccess = new FieldAccessEngine();
