import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  defineAslRules,
  Output,
  propagation,
  provider,
  compileHandler,
  Container,
  PipelineSettings,
  type HandlerContext,
} from '@leyyo/core';
import { Authenticate, ReadCaller } from '@leyyo/security';
import { attachSecurity, httpFixture } from './support.ts';

const { Api, Get } = httpFixture('baggage-trust-test');

const shop = defineAslRules<{ tenant: string }>('baggage-trust-test.Ctx', {
  tenant: { type: 'leyyo.core.PlainText', propagate: true, maxLength: 36 },
});

/** The raw input of a call names its caller: a service, a user or nobody. */
interface Raw {
  readonly caller?: 'service' | 'user';
}

/** A machine token has `sub` equal to its client; a user's token does not. */
const authenticate = (ctx: HandlerContext): boolean => {
  const caller = (ctx.raw as Raw | undefined)?.caller;
  if (caller === 'service') {
    ctx.set(AUTH_CLAIMS, { sub: 'pricing', azp: 'pricing' });
  } else if (caller === 'user') {
    ctx.set(AUTH_CLAIMS, { sub: 'u-1', azp: 'web' });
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

/**
 * Invokes a route as an HTTP call whose untrusted network brought `baggage`: the handler joins the
 * call's context (`joinScope`), as the server runs it, so it sees what the headers held.
 */
const call = (cls: typeof TenantApi | typeof PublicTenantApi, raw: Raw): Promise<unknown> =>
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
});
