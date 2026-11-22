import { callScope, fieldGuard, permissionCheck, provider } from '@leyyo/core';
import { fieldAccess } from './field-access.ts';
import { permissionEvaluation } from './permission-evaluation.ts';
import { SecurityProvider } from './security-provider.ts';

/**
 * Fills the hooks of leyyo/core when a security provider is attached: `fieldGuard` answers with
 * the field rules of this package (`@CanView`, `@DenyView`, ...), `permissionCheck` with
 * `permissionEvaluation`, the same answer as `@HasPermission`. Outside a call `permissionCheck`
 * leaves the answer to its fallback. Filled once; a provider attached again (in tests) finds them
 * filled by this package.
 */
class SecurityAreaHooks {
  private _isFilled = false;

  fill(): void {
    if (this._isFilled) {
      return;
    }
    fieldGuard.use(fieldAccess);
    permissionCheck.use((action, resource) => this._has(action, resource));
    this._isFilled = true;
  }

  private _has(action: string, resource: string | undefined): boolean | undefined {
    const scope = callScope();
    return scope?.isActive === true
      ? permissionEvaluation.allows(action, resource, scope)
      : undefined;
  }
}

const securityAreaHooks = new SecurityAreaHooks();

provider.defineArea<SecurityProvider>({
  area: 'security',
  base: SecurityProvider,
  onAttach: () => {
    securityAreaHooks.fill();
  },
});
