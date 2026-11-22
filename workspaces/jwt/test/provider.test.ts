import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { provider } from '@leyyo/core';
import type { AuthScheme, CallerGrants } from '@leyyo/security';
import {
  jose,
  JwtSecurityProvider,
  JwtSecuritySetup,
  type JwtSecuritySetupOptions,
} from '@leyyo/security-jwt';

/** The options of the product's own setup method. */
interface AcmeOptions {
  readonly url: string;
}

interface AcmeSetupOptions extends JwtSecuritySetupOptions {
  readonly acme?: AcmeOptions;
}

class AcmeSecuritySetup extends JwtSecuritySetup<AcmeSecurityProvider, AcmeSetupOptions> {
  acme(options: AcmeOptions): this {
    return this.set('acme', options);
  }
}

/** The provider of a product: the JWT scheme, a scheme of its own and the answers of its IAM. */
class AcmeSecurityProvider extends JwtSecurityProvider {
  readonly url: string;

  static override create(name?: string): AcmeSecuritySetup {
    return new AcmeSecuritySetup(
      name,
      (o: Readonly<AcmeSetupOptions>, n: string | undefined) => new AcmeSecurityProvider(n, o),
    );
  }

  protected constructor(name: string | undefined, options: Readonly<AcmeSetupOptions>) {
    super(name, options, 'acme');
    this.url = options.acme?.url ?? '';
  }

  override schemes(): Readonly<Record<string, AuthScheme>> {
    return {
      ...super.schemes(),
      session: { extract: () => undefined, verify: () => undefined },
    };
  }

  override loadPermissions(): CallerGrants {
    return { permissions: [`${this.url}:see`] };
  }
}

afterEach(() => {
  provider.$testClear('security');
});

describe('JwtSecurityProvider', () => {
  test('[security-t175] a product builds on it: its own setup method, schemes and answers', () => {
    const acme = AcmeSecurityProvider.create()
      .acme({ url: 'iam' })
      .jwt({ issuers: ['https://id.acme.test'] })
      .security({ defaultSchemes: ['jwt', 'session'] })
      .attach();
    assert.equal(acme.tech, 'acme');
    assert.equal(acme.native, jose);
    assert.equal(provider.get(JwtSecurityProvider), acme);
    testMatch.same([...acme.schemeMap.keys()], ['jwt', 'session']);
    testMatch.same(acme.settings.current?.issuers, ['https://id.acme.test']);
    testMatch.same(acme.loadPermissions(), { permissions: ['iam:see'] });
    assert.throws(
      () => JwtSecurityProvider.create().jwt({}).jwt({}),
      testMatch.error({ code: 'leyyo.core.provider.repeated-option' }),
    );
  });

  test('[security-t176] a scheme of .security() never replaces the jwt scheme of the provider', () => {
    const jwt = JwtSecurityProvider.create()
      .security({ schemes: { jwt: { extract: () => 'x', verify: () => undefined } } })
      .attach();
    assert.throws(
      () => jwt.schemeMap,
      testMatch.error({ code: 'leyyo.security.auth.scheme-set', params: { scheme: 'jwt' } }),
    );
  });
});
