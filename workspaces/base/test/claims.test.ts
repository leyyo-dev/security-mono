import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { AUTH_CLAIMS, Output, type AnyClass } from '@leyyo/core';
import {
  AllowClaim,
  Authenticate,
  CheckClaim,
  claimsMappers,
  claimTexts,
  DenyClaim,
  RequireClaim,
  SkipClaim,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('claims-test');

attachSecurity({
  authenticate: (ctx) => {
    ctx.set(AUTH_CLAIMS, (ctx.raw as Record<string, unknown> | undefined) ?? {});
    return true;
  },
});

@Api()
@Authenticate()
@AllowClaim('tier', 'gold', 'platinum')
class ClaimApi {
  @Get('/a')
  @DenyClaim('env', 'sandbox')
  @AllowClaim('address.country', 'TR')
  @Output('string')
  a(): string {
    return 'a';
  }

  @Get('/b')
  @RequireClaim('employee_no')
  @CheckClaim('age', (v) => typeof v === 'number' && v >= 18)
  @Output('string')
  b(): string {
    return 'b';
  }

  @Get('/c')
  @SkipClaim('tier')
  @Output('string')
  c(): string {
    return 'c';
  }
}

function run(member: string, claims: Record<string, unknown>, cls: AnyClass = ClaimApi) {
  return invokeHandler(cls, member, claims);
}

describe('claim rules', () => {
  test('[security-t33] values OR-ed, decorators AND-ed, nested and list claims, a deny refuses', async () => {
    const ok = { tier: 'gold', address: { country: 'TR' }, env: 'prod' };
    testMatch.like(await run('a', ok), { ok: true });
    testMatch.like(await run('a', { ...ok, tier: ['silver', 'platinum'] }), { ok: true });
    testMatch.like(await run('a', { ...ok, tier: 'silver' }), {
      status: 403,
      body: { name: 'leyyo.security.ClaimRequiredError', params: { claim: 'tier' } },
    });
    testMatch.like(await run('a', { ...ok, env: 'sandbox' }), {
      status: 403,
      body: { name: 'leyyo.security.ClaimDeniedError' },
    });
    testMatch.like(await run('a', { tier: 'gold', env: 'prod' }), { status: 403 });
  });

  test('[security-t34] strict equality, a needed claim and a test; a missing claim fails', async () => {
    testMatch.like(await run('a', { tier: 'gold', address: { country: 'tr' } }), {
      status: 403,
    });
    testMatch.like(await run('b', { tier: 'gold', employee_no: 'E1', age: 30 }), {
      ok: true,
    });
    testMatch.like(await run('b', { tier: 'gold', age: 30 }), { status: 403 });
    testMatch.like(await run('b', { tier: 'gold', employee_no: 'E1', age: '30' }), {
      status: 403,
    });
  });

  test('[security-t35] @SkipClaim cancels the class rule of one claim', async () => {
    testMatch.like(await run('c', {}), { ok: true });
  });

  test('[security-t36] a rule needs a name and, to compare, values', () => {
    assert.throws(
      () => AllowClaim('tier'),
      testMatch.error({ code: 'leyyo.security.claim.no-values' }),
    );
    assert.throws(
      () => RequireClaim(''),
      testMatch.error({ code: 'leyyo.security.claim.no-name' }),
    );
  });
});

@Api()
@Authenticate()
class DottedApi {
  @Get('/country')
  @DenyClaim('https://acme.example/address.country', 'XX')
  @Output('string')
  country(): string {
    return 'in';
  }

  @Get('/deep')
  @RequireClaim('org.unit.v2.code')
  @Output('string')
  deep(): string {
    return 'in';
  }
}

describe('a nested value of a claim whose name has dots', () => {
  test('[security-t318] the longest name a claim has is taken first, at every level', async () => {
    testMatch.like(
      await run('country', { 'https://acme.example/address': { country: 'XX' } }, DottedApi),
      { status: 403, body: { name: 'leyyo.security.ClaimDeniedError' } },
    );
    testMatch.like(
      await run('country', { 'https://acme.example/address': { country: 'TR' } }, DottedApi),
      { ok: true },
    );
    testMatch.like(await run('deep', { org: { 'unit.v2': { code: 1 } } }, DottedApi), {
      ok: true,
    });
    // A longer name without the rest of the path does not hide the value of a shorter one.
    testMatch.like(
      await run('deep', { 'org.unit': 'x', org: { unit: { v2: { code: 1 } } } }, DottedApi),
      { ok: true },
    );
    testMatch.like(await run('deep', { org: { unit: { v2: {} } } }, DottedApi), {
      status: 403,
    });
  });

  test('[security-t319] a claims mapper reads the same paths, and never an inherited name', () => {
    const mapper = claimsMappers.paths({ roles: 'https://acme.example/access.roles' });
    testMatch.like(mapper({ 'https://acme.example/access': { roles: ['editor'] } }), {
      roles: ['editor'],
    });
    const name = claimsMappers.paths({ roles: 'constructor.name' });
    assert.equal(JSON.stringify(name({})).includes('Object'), false);
  });
});

describe('claim texts', () => {
  test('[security-t37] a text alone or the texts of a list; empty texts and other types are left out', () => {
    testMatch.same(claimTexts.of('a'), ['a']);
    testMatch.same(claimTexts.of(''), []);
    testMatch.same(claimTexts.of(['a', 1, '', 'b']), ['a', 'b']);
    testMatch.same(claimTexts.of(undefined), []);
    testMatch.same(claimTexts.of({ a: 'b' }), []);
  });
});

describe('claim tests', () => {
  test('[security-t189] an async claim test fails where it is written; only true passes, a promise answered anyway fails the call', async () => {
    assert.throws(
      () => CheckClaim('age', (async () => Promise.resolve(true)) as unknown as () => boolean),
      testMatch.error({ code: 'leyyo.security.claim.async-test' }),
    );

    @Api()
    @Authenticate()
    class TestApi {
      @Get('/truthy')
      @CheckClaim('age', () => 1 as unknown as boolean)
      @Output('string')
      truthy(): string {
        return 'truthy';
      }

      @Get('/promise')
      @CheckClaim('age', () => Promise.resolve(true) as unknown as boolean)
      @Output('string')
      promise(): string {
        return 'promise';
      }
    }
    testMatch.like(await run('truthy', { age: 20 }, TestApi), { status: 403 });
    testMatch.like(await run('promise', { age: 20 }, TestApi), { status: 500 });
  });

  test('[security-t230] a refused claim is named in the error, never with its value', async () => {
    const ok = { tier: 'gold', address: { country: 'TR' }, env: 'prod' };
    const refusals = [
      { result: await run('a', { ...ok, tier: 'bronze-q7' }), value: 'bronze-q7', claim: 'tier' },
      { result: await run('a', { ...ok, env: 'sandbox' }), value: 'sandbox', claim: 'env' },
      {
        result: await run('b', { tier: 'gold', employee_no: 'E1', age: 'seventeen-x' }),
        value: 'seventeen-x',
        claim: 'age',
      },
    ];
    for (const { result, value, claim } of refusals) {
      testMatch.like(result, { status: 403, body: { params: { claim } } });
      const told = JSON.stringify({
        body: result.body,
        message: (result as { error?: { message?: unknown } }).error?.message,
        params: (result as { error?: { params?: unknown } }).error?.params,
      });
      assert.equal(told.includes(value), false, value);
    }
  });
});

@Api()
@Authenticate()
class NamespacedApi {
  @Get('/banned')
  @DenyClaim('https://acme.example/banned', true)
  @Output('string')
  banned(): string {
    return 'in';
  }

  @Get('/tier')
  @AllowClaim('https://acme.example/tier', 'gold')
  @Output('string')
  tier(): string {
    return 'in';
  }

  @Get('/inherited')
  @RequireClaim('constructor')
  @Output('string')
  inherited(): string {
    return 'in';
  }

  @Get('/inherited-path')
  @RequireClaim('address.toString')
  @Output('string')
  inheritedPath(): string {
    return 'in';
  }
}

describe('claim names', () => {
  test('[security-t301] a claim whose own name has dots (a namespaced one) is read as it is, so its deny refuses', async () => {
    const banned = { 'https://acme.example/banned': true };
    testMatch.like(await run('banned', banned, NamespacedApi), { status: 403 });
    testMatch.like(await run('banned', {}, NamespacedApi), { ok: true });
    const tier = { 'https://acme.example/tier': 'gold' };
    testMatch.like(await run('tier', tier, NamespacedApi), { ok: true });
  });

  test('[security-t302] a name every object inherits is no claim', async () => {
    testMatch.like(await run('inherited', {}, NamespacedApi), { status: 403 });
    testMatch.like(await run('inheritedPath', { address: {} }, NamespacedApi), { status: 403 });
  });
});
