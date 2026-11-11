import { callScope, fieldGuard, PERMISSIONS, permissionCheck } from '@leyyo/core';
import { fieldAccess } from './field-access.ts';

/** Puts this package behind the hooks of leyyo/core. */
export interface SecurityHooks {
  /**
   * Fills the hooks of leyyo/core, once at startup: `fieldGuard` answers with the field rules of
   * this package (`@CanView`, `@DenyView`, ...), `permissionCheck` with the permissions of the
   * call, named `<resource>:<action>` (the FQN of an entity, a project group) or `glo:<action>`
   * for every resource. Outside a call `permissionCheck` leaves the answer to its fallback.
   * @throws {DeveloperError} `leyyo.core.field-guard.hook-set` or
   * `leyyo.core.permission-check.hook-set` when another package filled them.
   */
  install(): void;
  /** Whether `install` ran. */
  readonly isInstalled: boolean;
}

class SecurityHooksImpl implements SecurityHooks {
  private _isInstalled = false;

  get isInstalled(): boolean {
    return this._isInstalled;
  }

  install(): void {
    fieldGuard.use(fieldAccess);
    permissionCheck.use((action, resource) => this._has(action, resource));
    this._isInstalled = true;
  }

  private _has(action: string, resource: string | undefined): boolean | undefined {
    const scope = callScope();
    if (scope?.isActive !== true) {
      return undefined;
    }
    const permissions = scope.find(PERMISSIONS) ?? [];
    return (
      permissions.includes(`glo:${action}`) ||
      (resource !== undefined && permissions.includes(`${resource}:${action}`))
    );
  }
}

/** The hooks of leyyo/core filled by this package. */
export const securityHooks: SecurityHooks = new SecurityHooksImpl();
