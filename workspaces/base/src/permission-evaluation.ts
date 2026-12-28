import {
  builtin,
  DeveloperError,
  registry,
  systemInfo,
  type AnyClass,
  type Token,
} from '@leyyo/core';
import { securityArea } from './security-area.ts';
import { SecurityProvider } from './security-provider.ts';
import { FQN } from './leyyo/namespace.ts';

/** What an evaluator reads from the call: its values by token (`PERMISSIONS`, a snapshot, ...). */
export interface PermissionScope {
  find<T>(token: Token<T>): T | undefined;
}

/** The scope of a permission that stands for the project group of the service. */
const THIS = 'this:';

/**
 * How permissions are decided, for `@HasPermission`, `@DenyPermission`, the field rules and
 * `permissionCheck` of leyyo/core alike: the security provider answers (`hasPermission`,
 * `denyPermission`; the default compares names in `PERMISSIONS`). `this:<action>` is an action on
 * the project group of the service (`project`), whatever the `@Resource`: in `gateway-service` and
 * `gateway-manager` it is `gateway:<action>`, so the code stays the same in every service of the
 * group while IAM and the token hold the full name.
 */
export interface PermissionEvaluation {
  /**
   * The project group `this:` stands for: `systemInfo.project` of `@leyyo/core` (`leyyo.project`
   * of the package.json, the `{name}` of the `{name}-mono` the service is built in, or the
   * manifest); `undefined` when none is given.
   */
  readonly project: string | undefined;
  /**
   * Whether the caller holds `action` on `resource` (`hasPermission` of the provider; its default
   * without one). `this:<action>` asks for `<action>` on `project`.
   * @throws {DeveloperError} `leyyo.security.permission.no-project` for `this:` without a project.
   */
  allows(action: string, resource: string | undefined, scope: PermissionScope): boolean;
  /**
   * Whether the caller holds a denied permission (`denyPermission` of the provider).
   * @throws {DeveloperError} `leyyo.security.permission.no-project` for `this:` without a project.
   */
  denies(action: string, resource: string | undefined, scope: PermissionScope): boolean;
  /**
   * The full name of a permission: `this:<action>` becomes `<project>:<action>`, any other name
   * stays as it is.
   * @throws {DeveloperError} `leyyo.security.permission.no-project` for `this:` without a project.
   */
  resolve(name: string): string;
  /** Back to the project of `systemInfo`. Only for tests. */
  $testReset(): void;
  /** Sets the project group `this:` stands for, instead of `systemInfo.project`. Only for tests. */
  $testUseProject(project: string | undefined): void;
}

class PermissionEvaluationImpl implements PermissionEvaluation {
  private _project: { readonly value: string | undefined } | undefined;

  get project(): string | undefined {
    return this._project === undefined ? systemInfo.project : this._project.value;
  }

  allows(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    const [name, on] = this._split(action, resource);
    const security = securityArea.find();
    return security === undefined
      ? SecurityProvider.prototype.hasPermission(name, on, scope)
      : security.hasPermission(name, on, scope);
  }

  denies(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    const [name, on] = this._split(action, resource);
    const security = securityArea.find();
    return security === undefined
      ? SecurityProvider.prototype.denyPermission(name, on, scope)
      : security.denyPermission(name, on, scope);
  }

  resolve(name: string): string {
    return name.startsWith(THIS)
      ? `${this._requireProject(name)}:${name.slice(THIS.length)}`
      : name;
  }

  $testReset(): void {
    this._project = undefined;
  }

  $testUseProject(project: string | undefined): void {
    this._project = { value: project };
  }

  /** The action and the resource asked: `this:<action>` is `<action>` on the project. */
  private _split(action: string, resource: string | undefined): [string, string | undefined] {
    return action.startsWith(THIS)
      ? [action.slice(THIS.length), this._requireProject(action)]
      : [action, resource];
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
          fix: 'Build the service in its {name}-mono (the build, @leyyo/build 2.0.68 or later, writes the group into dist/leyyo.summary.json), or set "leyyo": { "project": "<group>" } in its package.json.',
        },
      );
    }
    return project;
  }
}

/** How the permissions of the process are decided. */
export const permissionEvaluation: PermissionEvaluation = new PermissionEvaluationImpl();

const resourceDef = builtin(FQN.of('Resource'), () =>
  registry.define<string, 'class'>({
    fqn: FQN.of('Resource'),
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
