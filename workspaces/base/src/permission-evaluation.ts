import {
  builtin,
  DeveloperError,
  PERMISSIONS,
  registry,
  systemInfo,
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

/** The scope of a permission that stands for the project group of the service. */
const THIS = 'this:';

/**
 * How permissions are decided, for `@HasPermission`, `@DenyPermission` and `permissionCheck` of
 * leyyo/core alike. The default compares names in `PERMISSIONS`: `<resource>:<action>` with a
 * resource, the value as it is without one, and `glo:<action>` for every resource.
 * `this:<action>` is an action on the project group of the service (`project`), whatever the
 * `@Resource`: in `gateway-service` and `gateway-manager` it is `gateway:<action>`, so the code
 * stays the same in every service of the group while IAM and the token hold the full name. A
 * product sets its own once
 * (verbs on entities, the conditions of the grant that gave them). A grant that carries gates
 * allows only when they pass: the evaluator asks `gates.passes(grant.gates, scope, action,
 * resource)` for each allowing grant (OR over the grants, AND over the gates of one).
 */
export interface PermissionEvaluation {
  /** Whether the default evaluator is in use. */
  readonly isDefault: boolean;
  /**
   * The project group `this:` stands for: `systemInfo.project` of `@leyyo/core` (`leyyo.project`
   * of the package.json, the `{name}` of the `{name}-mono` the service is built in, or the
   * manifest); `undefined` when none is given.
   */
  readonly project: string | undefined;
  /**
   * Whether the caller may do `action` on `resource`. `this:<action>` asks the evaluator for
   * `<action>` on `project`.
   * @throws {DeveloperError} `leyyo.security.permission.no-project` for `this:` without a project.
   */
  allows(action: string, resource: string | undefined, scope: PermissionScope): boolean;
  /**
   * The full name of a permission: `this:<action>` becomes `<project>:<action>`, any other name
   * stays as it is.
   * @throws {DeveloperError} `leyyo.security.permission.no-project` for `this:` without a project.
   */
  resolve(name: string): string;
  /**
   * Sets the evaluator, once at startup.
   * @throws {DeveloperError} `leyyo.security.permission.evaluator-set` when one is set.
   */
  use(evaluator: PermissionEvaluator): void;
  /** Back to the default evaluator and to the project of `systemInfo`. Only for tests. */
  $testReset(): void;
  /** Sets the project group `this:` stands for, instead of `systemInfo.project`. Only for tests. */
  $testUseProject(project: string | undefined): void;
}

class PermissionEvaluationImpl implements PermissionEvaluation {
  private _evaluator: PermissionEvaluator | undefined;
  private _project: { readonly value: string | undefined } | undefined;

  get isDefault(): boolean {
    return this._evaluator === undefined;
  }

  get project(): string | undefined {
    return this._project === undefined ? systemInfo.project : this._project.value;
  }

  allows(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    const isThis = action.startsWith(THIS);
    return (this._evaluator ?? this._default)(
      isThis ? action.slice(THIS.length) : action,
      isThis ? this._requireProject(action) : resource,
      scope,
    );
  }

  resolve(name: string): string {
    return name.startsWith(THIS)
      ? `${this._requireProject(name)}:${name.slice(THIS.length)}`
      : name;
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
    this._project = undefined;
  }

  $testUseProject(project: string | undefined): void {
    this._project = { value: project };
  }

  /** The project for a `this:` permission; a `DeveloperError` when the service has none. */
  private _requireProject(name: string): string {
    const project = this.project;
    if (project === undefined) {
      throw new DeveloperError(
        'leyyo.security.permission.no-project',
        `${name} needs the project group of the service`,
        {
          permission: name,
          hint: 'this:<action> stands for <project>:<action>, the project group of the service; this service has none.',
          fix: 'Build the service in its {name}-mono (the build writes the group into leyyo.manifest.json), or set "leyyo": { "project": "<group>" } in its package.json.',
        },
      );
    }
    return project;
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
