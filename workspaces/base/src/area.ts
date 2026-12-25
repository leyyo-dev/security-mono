import {
  callScope,
  fieldGuard,
  isolated,
  lifecycleExtensions,
  permissionCheck,
  provider,
  testResets,
} from '@leyyo/core';
import { carriedSecurity } from './carried-security.ts';
import { fieldAccess } from './field-access.ts';
import { permissionEvaluation } from './permission-evaluation.ts';
import { SecurityProvider } from './security-provider.ts';

/**
 * Fills the hooks of leyyo/core when a security provider is attached: `fieldGuard` answers with
 * the field rules of this package (`@CanView`, `@DenyView`, ...), `permissionCheck` with
 * `permissionEvaluation`, the same answer as `@HasPermission`. Outside a call `permissionCheck`
 * leaves the answer to its fallback. Filled once per run of the resets of core: a provider attached
 * again after them (a second test application) fills them again.
 */
class SecurityAreaHooks {
  private _isFilled = false;
  private _hasFieldGuard = false;

  constructor() {
    // The test resets of core empty the hooks; the next attach fills them again.
    testResets.register('leyyo.security.area-hooks', () => {
      this._isFilled = false;
      this._hasFieldGuard = false;
    });
  }

  fill(): void {
    if (this._isFilled) {
      return;
    }
    this.fillFieldGuard();
    permissionCheck.use((action, resource) => this._has(action, resource));
    this._isFilled = true;
  }

  /**
   * Turns the field rules on, also without a provider: a rule nobody can answer closes its field
   * instead of leaving it open.
   */
  fillFieldGuard(): void {
    if (!this._hasFieldGuard) {
      fieldGuard.use(fieldAccess);
      this._hasFieldGuard = true;
    }
  }

  private _has(action: string, resource: string | undefined): boolean | undefined {
    const scope = callScope();
    return scope?.isActive === true
      ? permissionEvaluation.allows(action, resource, scope)
      : undefined;
  }
}

const securityAreaHooks = new SecurityAreaHooks();

// An isolated worker has no provider attached: the stand-in of the main thread's answers the
// hooks there, from the caller the main thread verified.
if (isolated.isWorker && carriedSecurity.find() !== undefined) {
  securityAreaHooks.fill();
}

provider.defineArea<SecurityProvider>({
  area: 'security',
  base: SecurityProvider,
  onAttach: () => {
    securityAreaHooks.fill();
  },
});

lifecycleExtensions.add({
  name: 'leyyo.security.field-rules',
  attach: () => {
    securityAreaHooks.fillFieldGuard();
    return () => undefined;
  },
});
