import { GROUPS, PERMISSIONS, ROLES, type HandlerContext } from '@leyyo/core';
import { applyLock } from './apply-lock.ts';
import type { CallerGrants } from './security-provider.ts';

/** Writes the grants `loadPermissions` of the security provider answered into the call. */
export type PermissionApply = (ctx: HandlerContext, grants: CallerGrants) => void | Promise<void>;

/**
 * How the grants of `@LoadPermissions` (and of `ReadCaller` on a public call) reach the call.
 * `@LoadPermissions` stays a check: the provider's `false` answers 403; only the writing of an
 * answer is replaceable. By default the lists go to `PERMISSIONS`, `ROLES` and `GROUPS`.
 */
export interface PermissionLoad {
  /**
   * The default writing: every list to its token, a list left out written empty, so after a load
   * no list is missing (a missing one means the grants were never loaded, which the deny rules
   * refuse); only the groups a scheme wrote from the token stay when the grants leave them out.
   * A replaced apply may call it and write more.
   */
  readonly defaultApply: PermissionApply;
  /**
   * Replaces the writing of the grants, once, before the start ends (the lock of the registry).
   * The replacement writes what the rules read (`PERMISSIONS`, `ROLES`, `GROUPS`, or the answers
   * of the provider that read elsewhere); call `defaultApply` to keep them and add more.
   * @throws {DeveloperError} `leyyo.security.load.apply-locked` after the lock,
   * `leyyo.security.load.apply-set` when it was replaced already.
   */
  setApply(apply: PermissionApply): void;
  /**
   * Members only leyyo packages use.
   * @internal
   */
  readonly $leyyo: PermissionLoadLeyyo;
  /** Back to the default apply. Only for tests. */
  $testReset(): void;
}

/**
 * The members of `permissionLoad` only leyyo packages use.
 * @internal
 */
export interface PermissionLoadLeyyo {
  /** Writes the grants with the apply in use. */
  apply(ctx: HandlerContext, grants: CallerGrants): Promise<void>;
}

/** The default writing of the grants (`PermissionLoad.defaultApply`). */
function writeGrants(ctx: HandlerContext, grants: CallerGrants): void {
  ctx.set(PERMISSIONS, Object.freeze([...(grants.permissions ?? [])]));
  ctx.set(ROLES, Object.freeze([...(grants.roles ?? [])]));
  if (grants.groups !== undefined) {
    ctx.set(GROUPS, Object.freeze([...grants.groups]));
  } else if (ctx.find(GROUPS) === undefined) {
    ctx.set(GROUPS, Object.freeze([]));
  }
}

class PermissionLoadImpl implements PermissionLoad {
  readonly defaultApply: PermissionApply = writeGrants;
  private _apply: PermissionApply | undefined;
  private readonly _leyyo: PermissionLoadLeyyo = {
    apply: (ctx, grants) => this._run(ctx, grants),
  };

  get $leyyo(): PermissionLoadLeyyo {
    return this._leyyo;
  }

  setApply(apply: PermissionApply): void {
    this._apply = applyLock.check('LoadPermissions', 'permissionLoad', this._apply, apply);
  }

  $testReset(): void {
    this._apply = undefined;
  }

  private async _run(ctx: HandlerContext, grants: CallerGrants): Promise<void> {
    await (this._apply ?? this.defaultApply)(ctx, grants);
  }
}

/** How the grants of `@LoadPermissions` are written into the call. */
export const permissionLoad: PermissionLoad = new PermissionLoadImpl();
