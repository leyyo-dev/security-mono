import { describe, expect, it } from 'vitest';
import { AUTH_CLAIMS, registry, type AnyClass, type DeveloperError } from '@leyyo/core';
import {
  AllowClaim,
  Authenticate,
  CheckClaim,
  claimTexts,
  DenyClaim,
  RequireClaim,
  SkipClaim,
} from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('claims-test');

registry.get(Authenticate).setCallback((ctx) => {
  ctx.set(AUTH_CLAIMS, (ctx.raw as Record<string, unknown> | undefined) ?? {});
  return true;
});

@Api()
@Authenticate()
@AllowClaim('tier', 'gold', 'platinum')
class ClaimApi {
  @Get('/a')
  @DenyClaim('env', 'sandbox')
  @AllowClaim('address.country', 'TR')
  a(): string {
    return 'a';
  }

  @Get('/b')
  @RequireClaim('employee_no')
  @CheckClaim('age', (v) => typeof v === 'number' && v >= 18)
  b(): string {
    return 'b';
  }

  @Get('/c')
  @SkipClaim('tier')
  c(): string {
    return 'c';
  }
}

function run(member: string, claims: Record<string, unknown>, cls: AnyClass = ClaimApi) {
  return invokeHandler(cls, member, claims);
}

describe('[9.1] claim rules', () => {
  it('[9.1.1] values OR-ed, decorators AND-ed, nested and list claims, a deny refuses', async () => {
    const ok = { tier: 'gold', address: { country: 'TR' }, env: 'prod' };
    expect(await run('a', ok)).toMatchObject({ ok: true });
    expect(await run('a', { ...ok, tier: ['silver', 'platinum'] })).toMatchObject({ ok: true });
    expect(await run('a', { ...ok, tier: 'silver' })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.ClaimRequiredError', params: { claim: 'tier' } },
    });
    expect(await run('a', { ...ok, env: 'sandbox' })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.ClaimDeniedError' },
    });
    expect(await run('a', { tier: 'gold', env: 'prod' })).toMatchObject({ status: 403 });
  });

  it('[9.1.2] strict equality, a needed claim and a test; a missing claim fails', async () => {
    expect(await run('a', { tier: 'gold', address: { country: 'tr' } })).toMatchObject({
      status: 403,
    });
    expect(await run('b', { tier: 'gold', employee_no: 'E1', age: 30 })).toMatchObject({
      ok: true,
    });
    expect(await run('b', { tier: 'gold', age: 30 })).toMatchObject({ status: 403 });
    expect(await run('b', { tier: 'gold', employee_no: 'E1', age: '30' })).toMatchObject({
      status: 403,
    });
  });

  it('[9.1.3] @SkipClaim cancels the class rule of one claim', async () => {
    expect(await run('c', {})).toMatchObject({ ok: true });
  });

  it('[9.1.4] a rule needs a name and, to compare, values', () => {
    expect(() => AllowClaim('tier')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.claim.no-values' }) as DeveloperError,
    );
    expect(() => RequireClaim('')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.claim.no-name' }) as DeveloperError,
    );
  });
});

describe('[9.2] claim texts', () => {
  it('[9.2.1] a text alone or the texts of a list; empty texts and other types are left out', () => {
    expect(claimTexts.of('a')).toEqual(['a']);
    expect(claimTexts.of('')).toEqual([]);
    expect(claimTexts.of(['a', 1, '', 'b'])).toEqual(['a', 'b']);
    expect(claimTexts.of(undefined)).toEqual([]);
    expect(claimTexts.of({ a: 'b' })).toEqual([]);
  });
});
