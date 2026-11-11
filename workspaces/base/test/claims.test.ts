import { describe, expect, it } from 'vitest';
import {
  AUTH_CLAIMS,
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  PipelineSettings,
  registry,
  type AnyClass,
  type DeveloperError,
} from '@leyyo/core';
import {
  AllowClaim,
  Authenticate,
  CheckClaim,
  DenyClaim,
  RequireClaim,
  SkipClaim,
} from '@leyyo/security';

const hostDef = defineHost({ fqn: 'claims-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'claims-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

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
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: new PipelineSettings(),
  }).invoke(claims);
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
