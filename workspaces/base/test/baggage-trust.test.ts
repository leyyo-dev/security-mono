import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  config,
  defineAslRules,
  envSource,
  Output,
  propagation,
  provider,
  compileHandler,
  Container,
  PipelineSettings,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import {
  AllowM2m,
  Authenticate,
  HasPermission,
  LoadPermissions,
  ReadCaller,
  RequireM2m,
} from '@leyyo/security';
import { attachSecurity, httpFixture } from './support.ts';

const { Api, Get } = httpFixture('baggage-trust-test');

const shop = defineAslRules<{ tenant: string }>('baggage-trust-test.Ctx', {
  tenant: { type: 'leyyo.core.PlainText', propagate: true, maxLength: 36 },
});

/** The raw input of a call names its caller: a service, a user or nobody. */
interface Raw {
  readonly caller?: 'service' | 'user';
  /** The `act` claim of the user's token (an exchanged one). */
  readonly act?: unknown;
}

/** A machine token has `sub` equal to its client; a user's token does not. */
const authenticate = (ctx: HandlerContext): boolean => {
  const { caller, act } = (ctx.raw as Raw | undefined) ?? {};
  if (caller === 'service') {
    ctx.set(AUTH_CLAIMS, { sub: 'pricing', azp: 'pricing' });
  } else if (caller === 'user') {
    ctx.set(AUTH_CLAIMS, { sub: 'u-1', azp: 'web', ...(act === undefined ? {} : { act }) });
  }
  return caller !== undefined;
};

@Api()
@Authenticate()
class TenantApi {
  @Get('/tenant')
  @Output('unknown')
  tenant(): { tenant: string | undefined; isFromPlatform: boolean } {
    return { tenant: shop.tenant, isFromPlatform: propagation.isFromPlatform };
  }
}

@Api()
@ReadCaller()
class PublicTenantApi {
  @Get('/public-tenant')
  @Output('unknown')
  tenant(): { tenant: string | undefined } {
    return { tenant: shop.tenant };
  }
}

@Api()
@Authenticate()
@RequireM2m()
class ServiceApi {
  @Get('/service')
  @Output('unknown')
  tenant(): string {
    return 'ok';
  }
}

@Api()
@Authenticate()
@LoadPermissions()
@AllowM2m()
class OrderApi {
  @Get('/orders')
  @HasPermission('order:read')
  @Output('unknown')
  tenant(): string {
    return 'ok';
  }
}

/** Loads the config with `SECURITY_TRUSTED_ACTORS`. */
const trust = (actors: string): void => {
  config.$testReset();
  config.load({ sources: [envSource({ env: { SECURITY_TRUSTED_ACTORS: actors } })] });
};

/**
 * Invokes a route as an HTTP call whose untrusted network brought `baggage`: the handler joins the
 * call's context (`joinScope`), as the server runs it, so it sees what the headers held.
 */
const call = (cls: AnyClass, raw: Raw): Promise<unknown> =>
  asl.run('http', async () => {
    propagation.fromInbound({ baggage: 'baggage-trust-test.Ctx.tenant=%22izmir%22' });
    return compileHandler(cls, 'tenant', {
      container: new Container({ classes: [cls] }),
      pipeline: new PipelineSettings(),
      joinScope: true,
    }).invoke(raw);
  });

afterEach(() => {
  provider.$testClear('security');
  config.$testReset();
});

describe('the baggage of a service (common-1777)', () => {
  test('[security-t235] a machine token takes the baggage; a user token does not, whatever the network', async () => {
    attachSecurity({ authenticate });
    testMatch.like(await call(TenantApi, { caller: 'service' }), {
      ok: true,
      body: { tenant: 'izmir', isFromPlatform: true },
    });
    testMatch.like(await call(TenantApi, { caller: 'user' }), {
      ok: true,
      body: { tenant: undefined, isFromPlatform: false },
    });
    testMatch.like(await call(TenantApi, {}), { ok: false, status: 401 });
  });

  test('[security-t236] a public route read by ReadCaller trusts a machine token too', async () => {
    attachSecurity({ authenticate });
    testMatch.like(await call(PublicTenantApi, { caller: 'service' }), {
      ok: true,
      body: { tenant: 'izmir' },
    });
    const anonymous = await call(PublicTenantApi, {});
    testMatch.like(anonymous, { ok: true, body: { tenant: undefined } });
    assert.equal(shop.tenant, undefined);
  });

  test('[security-t311] a user token exchanged by a service of SECURITY_TRUSTED_ACTORS takes the baggage', async () => {
    attachSecurity({ authenticate });
    trust('pricing;checkout');
    const raw: Raw = { caller: 'user', act: { sub: 'checkout' } };
    testMatch.like(await call(TenantApi, raw), {
      ok: true,
      body: { tenant: 'izmir', isFromPlatform: true },
    });
    testMatch.like(await call(PublicTenantApi, raw), { ok: true, body: { tenant: 'izmir' } });
  });

  test('[security-t312] any other actor leaves the baggage out: not listed, an earlier one, malformed, no list', async () => {
    attachSecurity({ authenticate });
    const left = { ok: true, body: { tenant: undefined, isFromPlatform: false } };
    trust('checkout');
    const acts: unknown[] = [
      undefined,
      { sub: 'u-2' },
      { sub: 'u-2', act: { sub: 'checkout' } },
      { sub: '' },
      { sub: ['checkout'] },
      {},
      'checkout',
      null,
    ];
    for (const act of acts) {
      testMatch.like(await call(TenantApi, { caller: 'user', act }), left);
    }
    const listed: Raw = { caller: 'user', act: { sub: 'checkout' } };
    trust('');
    testMatch.like(await call(TenantApi, listed), left);
    config.$testReset();
    testMatch.like(await call(TenantApi, listed), left);
  });

  test('[security-t313] the call of a trusted actor stays the user call: no machine, no skipped permission', async () => {
    attachSecurity({ authenticate, loadPermissions: () => ({ permissions: [] }) });
    trust('checkout');
    const raw: Raw = { caller: 'user', act: { sub: 'checkout' } };
    testMatch.like(await call(ServiceApi, raw), {
      status: 403,
      body: { name: 'leyyo.security.UserTokenDeniedError' },
    });
    testMatch.like(await call(OrderApi, raw), { ok: false, status: 403 });
    testMatch.like(await call(OrderApi, { caller: 'service' }), { ok: true });
  });
});
