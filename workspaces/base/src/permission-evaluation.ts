import {
  builtin,
  DeveloperError,
  PERMISSIONS,
  registry,
  type AnyClass,
  type Token,
} from '@leyyo/core';

/** What an evaluator reads from the call: its values by token (`PERMISSIONS`, a snapshot, ...). */
export interface PermissionScope {
  find<T>(token: Token<T>): T | undefined;
}

/**
 * Decides whether the caller may do `action` on `resource` (the name of `@Resource`, an entity, a
 * project group; `undefined` when the permission names it all), reading what it needs from the
 * call.
 */
export type PermissionEvaluator = (
  action: string,
  resource: string | undefined,
  scope: PermissionScope,
) => boolean;

/**
 * How permissions are decided, for `@HasPermission`, `@DenyPermission` and `permissionCheck` of
 * leyyo/core alike. The default compares names in `PERMISSIONS`: `<resource>:<action>` with a
 * resource, the value as it is without one, and `glo:<action>` for every resource. A product sets its own once
 * (verbs on entities, the conditions of the grant that gave them). A grant that carries gates
 * allows only when they pass: the evaluator asks `gates.passes(grant.gates, scope, action,
 * resource)` for each allowing grant (OR over the grants, AND over the gates of one).
 */
export interface PermissionEvaluation {
  /** Whether the default evaluator is in use. */
  readonly isDefault: boolean;
  /** Whether the caller may do `action` on `resource`. */
  allows(action: string, resource: string | undefined, scope: PermissionScope): boolean;
  /**
   * Sets the evaluator, once at startup.
   * @throws {DeveloperError} `leyyo.security.permission.evaluator-set` when one is set.
   */
  use(evaluator: PermissionEvaluator): void;
  /** Back to the default evaluator. Only for tests. */
  $testReset(): void;
}

class PermissionEvaluationImpl implements PermissionEvaluation {
  private _evaluator: PermissionEvaluator | undefined;

  get isDefault(): boolean {
    return this._evaluator === undefined;
  }

  allows(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    return (this._evaluator ?? this._default)(action, resource, scope);
  }

  use(evaluator: PermissionEvaluator): void {
    if (this._evaluator !== undefined) {
      throw new DeveloperError(
        'leyyo.security.permission.evaluator-set',
        'The permission evaluator is set already',
        {
          hint: 'One evaluator decides every permission of the process, so the checks never disagree.',
          fix: 'Keep one permissionEvaluation.use(...), in the startup code or in one security package.',
        },
      );
    }
    this._evaluator = evaluator;
  }

  $testReset(): void {
    this._evaluator = undefined;
  }

  private _default(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    const permissions = scope.find(PERMISSIONS) ?? [];
    return (
      permissions.includes(resource === undefined ? action : `${resource}:${action}`) ||
      permissions.includes(`glo:${action}`)
    );
  }
}

/** How the permissions of the process are decided. */
export const permissionEvaluation: PermissionEvaluation = new PermissionEvaluationImpl();

const resourceDef = builtin('leyyo.security.Resource', () =>
  registry.define<string>({
    fqn: 'leyyo.security.Resource',
    targets: ['class'],
    tags: ['security'],
    validate: (name) => {
      if (name.trim() === '') {
        throw new DeveloperError('leyyo.security.resource.no-name', '@Resource needs a name', {
          hint: 'The permissions of the class are about this resource; an empty name names nothing.',
          fix: "Name the resource: @Resource('voucher').",
        });
      }
    },
  }),
);

/**
 * Names the resource of a class, so its permission rules name only the action:
 * `@Resource('voucher')` with `@HasPermission('confirm')` asks for `confirm` on `voucher`.
 */
export const Resource = resourceDef.factory((name: string) => resourceDef.decorate(name));

/**
 * The resource of a class, from its `@Resource`; `undefined` without one.
 * @internal
 */
export function resourceOf(cls: AnyClass): string | undefined {
  return registry.decoratorsOf(cls, { def: resourceDef }).find((e) => e.member === undefined)
    ?.options as string | undefined;
}
