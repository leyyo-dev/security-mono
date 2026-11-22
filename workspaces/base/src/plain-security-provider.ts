import type { ProviderFactory } from '@leyyo/core';
import {
  SecurityProvider,
  SecuritySetup,
  type SecurityOptions,
  type SecuritySetupOptions,
} from './security-provider.ts';

/**
 * A security provider without a technology of its own: only the schemes given to
 * `.security({ schemes })` (`basicAuth.scheme(...)`, `apiKeyAuth.scheme(...)`, a scheme of the
 * application) and the defaults of `SecurityProvider`. For a service without JWTs (partners with
 * API keys, tools with a user and a password) and for tests:
 * `PlainSecurityProvider.create().security({ defaultSchemes: ['api-key'], schemes: { 'api-key': ... } }).attach()`.
 */
export class PlainSecurityProvider extends SecurityProvider<undefined> {
  readonly native = undefined;

  /** The setup of the plain security provider. */
  static create(name?: string): SecuritySetup<PlainSecurityProvider> {
    const factory: ProviderFactory<PlainSecurityProvider, SecuritySetupOptions> = (o, n) =>
      new PlainSecurityProvider(n, o.security);
    return new SecuritySetup(name, factory);
  }

  protected constructor(name: string | undefined, options: SecurityOptions | undefined) {
    super('plain', name, options);
  }
}
