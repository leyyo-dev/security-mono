import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  AUTH_CLAIMS,
  compileHandler,
  config,
  Container,
  defineEndpoint,
  defineHost,
  PERMISSIONS,
  PipelineSettings,
  registry,
  type AnyClass,
  type ConfigSource,
  type DeveloperError,
} from '@leyyo/core';
import {
  AllowClient,
  AllowM2m,
  AllowOwnAudience,
  Authenticate,
  DenyDelegation,
  DenyM2m,
  HasPermission,
  LoadPermissions,
  MaxAuthAge,
  RequireAcr,
  RequireAmr,
  RequireAuthorizationDetails,
  RequireBoundToken,
  RequireM2m,
  SkipTokenCheck,
  tokenChecks,
} from '@leyyo/security';

const hostDef = defineHost({ fqn: 'token-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'token-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

interface Raw {
  readonly claims?: Record<string, unknown>;
  readonly perms?: string[];
}

registry.get(Authenticate).setCallback((ctx) => {
  ctx.set(AUTH_CLAIMS, (ctx.raw as Raw | undefined)?.claims ?? {});
  return true;
});
registry.get(LoadPermissions).setCallback((ctx) => {
  ctx.set(PERMISSIONS, (ctx.raw as Raw | undefined)?.perms ?? []);
  return true;
});

@Api()
@Authenticate()
@AllowOwnAudience()
class TokenApi {
  @Get('/client')
  @AllowClient('web', 'mobile')
  @DenyDelegation()
  client(): string {
    return 'client';
  }

  @Get('/user')
  @DenyM2m()
  @RequireAcr('medium')
  @RequireAmr('mfa', 'hwk')
  @MaxAuthAge(300)
  user(): string {
    return 'user';
  }

  @Get('/bound')
  @RequireBoundToken()
  @RequireAuthorizationDetails('payment_initiation')
  bound(): string {
    return 'bound';
  }

  @Get('/open')
  @SkipTokenCheck('audience')
  open(): string {
    return 'open';
  }
}

@Api()
@Authenticate()
@LoadPermissions()
class MachineApi {
  @Get('/sync')
  @AllowM2m()
  @HasPermission('sync:run')
  sync(): string {
    return 'sync';
  }

  @Get('/plain')
  @HasPermission('sync:run')
  plain(): string {
    return 'plain';
  }

  @Get('/internal')
  @RequireM2m()
  internal(): string {
    return 'internal';
  }
}

function run(member: string, raw: Raw, cls: AnyClass = TokenApi) {
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: new PipelineSettings(),
  }).invoke(raw);
}

function source(values: Record<string, unknown>): ConfigSource {
  return { name: 'env', keys: () => Object.keys(values), get: (key) => values[key] };
}

const user = { sub: 'u1', azp: 'web', aud: ['orders'] };
const now = (): number => Math.floor(Date.now() / 1000);

beforeAll(() => {
  config.load({ sources: [source({ SECURITY_RESOURCE_ID: 'orders' })] });
});

afterEach(() => {
  tokenChecks.$testReset();
});

describe('[10.1] token rules', () => {
  it('[10.1.1] the own audience and the client; a delegated token is refused', async () => {
    expect(await run('client', { claims: user })).toMatchObject({ ok: true });
    expect(await run('client', { claims: { ...user, aud: 'billing' } })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.AudienceNotAllowedError' },
    });
    expect(await run('client', { claims: { ...user, azp: 'cli' } })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.ClientNotAllowedError' },
    });
    expect(await run('client', { claims: { ...user, act: { sub: 'admin' } } })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.DelegationDeniedError' },
    });
  });

  it('[10.1.2] a user, the sign-in level, method and age', async () => {
    const ok = { ...user, acr: 'high', amr: ['pwd', 'mfa'], auth_time: now() - 60 };
    expect(await run('user', { claims: ok })).toMatchObject({ ok: true });
    expect(await run('user', { claims: { ...ok, sub: 'web' } })).toMatchObject({
      body: { name: 'leyyo.security.MachineTokenDeniedError' },
    });
    expect(await run('user', { claims: { ...ok, acr: 'low' } })).toMatchObject({
      body: { name: 'leyyo.security.AuthLevelTooLowError' },
    });
    expect(await run('user', { claims: { ...ok, acr: 'unknown' } })).toMatchObject({
      status: 403,
    });
    expect(await run('user', { claims: { ...ok, amr: ['pwd'] } })).toMatchObject({
      body: { name: 'leyyo.security.AuthMethodRequiredError' },
    });
    expect(await run('user', { claims: { ...ok, auth_time: now() - 600 } })).toMatchObject({
      body: { name: 'leyyo.security.AuthTooOldError' },
    });
  });

  it('[10.1.3] a bound token with authorization details; the proof verifier decides', async () => {
    const ok = {
      ...user,
      cnf: { jkt: 'thumb' },
      authorization_details: [{ type: 'payment_initiation' }],
    };
    expect(await run('bound', { claims: ok })).toMatchObject({ ok: true });
    expect(await run('bound', { claims: { ...ok, cnf: undefined } })).toMatchObject({
      body: { name: 'leyyo.security.TokenNotBoundError' },
    });
    expect(
      await run('bound', { claims: { ...ok, authorization_details: [{ type: 'account' }] } }),
    ).toMatchObject({ body: { name: 'leyyo.security.AuthorizationDetailsRequiredError' } });
    tokenChecks.useBindingVerifier(() => false);
    expect(await run('bound', { claims: ok })).toMatchObject({
      body: { name: 'leyyo.security.TokenNotBoundError' },
    });
  });

  it('[10.1.4] @SkipTokenCheck cancels a family of the class', async () => {
    expect(await run('open', { claims: { ...user, aud: 'billing' } })).toMatchObject({ ok: true });
  });

  it('[10.1.5] a rule needs its values', () => {
    expect(() => AllowClient()).toThrow(
      expect.objectContaining({ code: 'leyyo.security.token.no-clients' }) as DeveloperError,
    );
    expect(() => MaxAuthAge(0)).toThrow(
      expect.objectContaining({ code: 'leyyo.security.token.invalid-age' }) as DeveloperError,
    );
  });
});

describe('[10.2] machine tokens', () => {
  it('[10.2.1] @AllowM2m lets a machine token pass the permission rules, not a user', async () => {
    const machine = { claims: { azp: 'sync-job' } };
    expect(await run('sync', machine, MachineApi)).toMatchObject({ ok: true });
    expect(await run('plain', machine, MachineApi)).toMatchObject({ status: 403 });
    expect(await run('sync', { claims: user }, MachineApi)).toMatchObject({ status: 403 });
    expect(await run('sync', { claims: user, perms: ['sync:run'] }, MachineApi)).toMatchObject({
      ok: true,
    });
  });

  it('[10.2.2] the machine test is pluggable, once', async () => {
    tokenChecks.useMachineTest((c) => c['gty'] === 'client-credentials');
    expect(await run('sync', { claims: { azp: 'sync-job' } }, MachineApi)).toMatchObject({
      status: 403,
    });
    expect(() => {
      tokenChecks.useMachineTest(() => true);
    }).toThrow(
      expect.objectContaining({
        code: 'leyyo.security.token.machine-test-set',
      }) as DeveloperError,
    );
  });

  it('[10.2.3] @AllowM2m conflicts with the sign-in checks', () => {
    expect(() => {
      @Api()
      class Bad {
        @AllowM2m()
        @RequireAcr('high')
        m(): string {
          return 'm';
        }
      }
      return Bad;
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.core.decorator.conflict' }) as DeveloperError,
    );
  });

  it('[10.2.4] @RequireM2m takes a machine token only; a user is refused, whatever granted', async () => {
    expect(await run('internal', { claims: { azp: 'sync-job' } }, MachineApi)).toMatchObject({
      ok: true,
    });
    expect(
      await run('internal', { claims: { sub: 'sync-job', azp: 'sync-job' } }, MachineApi),
    ).toMatchObject({ ok: true });
    expect(await run('internal', { claims: user, perms: ['sync:run'] }, MachineApi)).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.UserTokenDeniedError' },
    });
    tokenChecks.useMachineTest((c) => c['gty'] === 'client-credentials');
    expect(await run('internal', { claims: { azp: 'sync-job' } }, MachineApi)).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.UserTokenDeniedError' },
    });
  });

  it('[10.2.5] @RequireM2m conflicts with @DenyM2m and the sign-in checks', () => {
    for (const other of [DenyM2m(), MaxAuthAge(60)]) {
      expect(() => {
        @Api()
        class Bad {
          @RequireM2m()
          @other
          m(): string {
            return 'm';
          }
        }
        return Bad;
      }).toThrow(
        expect.objectContaining({ code: 'leyyo.core.decorator.conflict' }) as DeveloperError,
      );
    }
  });
});
