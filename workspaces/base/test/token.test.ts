import { afterEach, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  type AnyClass,
  AUTH_CLAIMS,
  config,
  Container,
  envSource,
  lifecycleExtensions,
  Output,
  pipeline,
  registry,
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
  Public,
  RequireAcr,
  RequireAmr,
  RequireAuthorizationDetails,
  RequireBoundToken,
  RequireM2m,
  SkipTokenCheck,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler, type SecurityAnswers } from './support.ts';

const { Api, Get } = httpFixture('token-test');

interface Raw {
  readonly claims?: Record<string, unknown>;
  readonly perms?: string[];
}

const base: SecurityAnswers = {
  authenticate: (ctx) => {
    ctx.set(AUTH_CLAIMS, (ctx.raw as Raw | undefined)?.claims ?? {});
    return true;
  },
  loadPermissions: (ctx) => ({ permissions: (ctx.raw as Raw | undefined)?.perms ?? [] }),
};
attachSecurity(base);

@Api()
@Authenticate()
@AllowOwnAudience()
class TokenApi {
  @Get('/client')
  @AllowClient('web', 'mobile')
  @DenyDelegation()
  @Output('string')
  client(): string {
    return 'client';
  }

  @Get('/user')
  @DenyM2m()
  @RequireAcr('medium')
  @RequireAmr('mfa', 'hwk')
  @MaxAuthAge(300)
  @Output('string')
  user(): string {
    return 'user';
  }

  @Get('/bound')
  @RequireBoundToken()
  @RequireAuthorizationDetails('payment_initiation')
  @Output('string')
  bound(): string {
    return 'bound';
  }

  @Get('/open')
  @SkipTokenCheck('audience')
  @Output('string')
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
  @Output('string')
  sync(): string {
    return 'sync';
  }

  @Get('/plain')
  @HasPermission('sync:run')
  @Output('string')
  plain(): string {
    return 'plain';
  }

  @Get('/internal')
  @RequireM2m()
  @Output('string')
  internal(): string {
    return 'internal';
  }
}

// No @Authenticate: its calls have no claims.
@Api()
@LoadPermissions()
class AnonApi {
  @Get('/anon/sync')
  @AllowM2m()
  @HasPermission('sync:run')
  @Output('string')
  sync(): string {
    return 'sync';
  }

  @Get('/anon/internal')
  @RequireM2m()
  @Output('string')
  internal(): string {
    return 'internal';
  }
}

// Decorated before the config is loaded, so its unknown level is found at start or on the call.
@Api()
@Authenticate()
class AcrApi {
  @Get('/acr')
  @RequireAcr('ultra')
  @Output('string')
  acr(): string {
    return 'acr';
  }
}

function extension(name: string): () => void {
  return () => {
    lifecycleExtensions
      .list()
      .find((e) => e.name === name)
      ?.attach(new Container({ classes: [] }));
  };
}

function run(member: string, raw: Raw, cls: AnyClass = TokenApi) {
  return invokeHandler(cls, member, raw);
}

const user = { sub: 'u1', azp: 'web', aud: ['orders'] };
const now = (): number => Math.floor(Date.now() / 1000);

beforeAll(() => {
  config.load({ sources: [envSource({ env: { SECURITY_RESOURCE_ID: 'orders' } })] });
});

afterEach(() => {
  attachSecurity(base);
});

describe('token rules', () => {
  test('[security-t118] the own audience and the client; a delegated token is refused', async () => {
    testMatch.like(await run('client', { claims: user }), { ok: true });
    testMatch.like(await run('client', { claims: { ...user, aud: 'billing' } }), {
      status: 403,
      body: { name: 'leyyo.security.AudienceNotAllowedError' },
    });
    testMatch.like(await run('client', { claims: { ...user, azp: 'cli' } }), {
      status: 403,
      body: { name: 'leyyo.security.ClientNotAllowedError' },
    });
    testMatch.like(await run('client', { claims: { ...user, act: { sub: 'admin' } } }), {
      status: 403,
      body: { name: 'leyyo.security.DelegationDeniedError' },
    });
  });

  test('[security-t119] a user, the sign-in level, method and age', async () => {
    const ok = { ...user, acr: 'high', amr: ['pwd', 'mfa'], auth_time: now() - 60 };
    testMatch.like(await run('user', { claims: ok }), { ok: true });
    testMatch.like(await run('user', { claims: { ...ok, sub: 'web' } }), {
      body: { name: 'leyyo.security.MachineTokenDeniedError' },
    });
    testMatch.like(await run('user', { claims: { ...ok, acr: 'low' } }), {
      body: { name: 'leyyo.security.AuthLevelTooLowError' },
    });
    testMatch.like(await run('user', { claims: { ...ok, acr: 'unknown' } }), {
      status: 403,
    });
    testMatch.like(await run('user', { claims: { ...ok, amr: ['pwd'] } }), {
      body: { name: 'leyyo.security.AuthMethodRequiredError' },
    });
    testMatch.like(await run('user', { claims: { ...ok, auth_time: now() - 600 } }), {
      body: { name: 'leyyo.security.AuthTooOldError' },
    });
  });

  test('[security-t120] a bound token with authorization details; the proof verifier decides', async () => {
    attachSecurity({ ...base, verifyBinding: (_ctx, cnf) => cnf['jkt'] === 'thumb' });
    const ok = {
      ...user,
      cnf: { jkt: 'thumb' },
      authorization_details: [{ type: 'payment_initiation' }],
    };
    testMatch.like(await run('bound', { claims: ok }), { ok: true });
    testMatch.like(await run('bound', { claims: { ...ok, cnf: undefined } }), {
      body: { name: 'leyyo.security.TokenNotBoundError' },
    });
    testMatch.like(
      await run('bound', { claims: { ...ok, authorization_details: [{ type: 'account' }] } }),
      { body: { name: 'leyyo.security.AuthorizationDetailsRequiredError' } },
    );
    testMatch.like(await run('bound', { claims: { ...ok, cnf: { jkt: 'other' } } }), {
      body: { name: 'leyyo.security.TokenNotBoundError' },
    });
  });

  test('[security-t121] @SkipTokenCheck cancels a family of the class', async () => {
    testMatch.like(await run('open', { claims: { ...user, aud: 'billing' } }), { ok: true });
  });

  test('[security-t122] a rule needs its values', () => {
    assert.throws(
      () => AllowClient(),
      testMatch.error({ code: 'leyyo.security.token.no-clients' }),
    );
    assert.throws(
      () => MaxAuthAge(0),
      testMatch.error({ code: 'leyyo.security.token.invalid-age' }),
    );
  });

  test('[security-t123] a level SECURITY_ACR_LEVELS does not have never passes: at the decorator, at start, on the call', async () => {
    assert.throws(
      () => RequireAcr('ultra'),
      testMatch.error({ code: 'leyyo.security.token.unknown-acr' }),
    );
    assert.throws(
      extension('leyyo.security.RequireAcr'),
      testMatch.error({ code: 'leyyo.security.token.unknown-acr' }),
    );
    testMatch.like(await run('acr', { claims: { ...user, acr: 'high' } }, AcrApi), {
      ok: false,
      status: 500,
    });
  });

  test('[security-t124] a bound token needs a binding verifier: at start and on the call', async () => {
    const ok = {
      ...user,
      cnf: { jkt: 'thumb' },
      authorization_details: [{ type: 'payment_initiation' }],
    };
    testMatch.like(await run('bound', { claims: ok }), { ok: false, status: 500 });
    assert.throws(
      extension('leyyo.security.RequireBoundToken'),
      testMatch.error({
        code: 'leyyo.security.provider.missing-hook',
      }),
    );
    attachSecurity({ ...base, verifyBinding: () => true });
    extension('leyyo.security.RequireBoundToken')();
    testMatch.like(await run('bound', { claims: ok }), { ok: true });
  });
});

describe('machine tokens', () => {
  test('[security-t125] @AllowM2m lets a machine token pass the permission rules, not a user', async () => {
    const machine = { claims: { sub: 'sync-job', azp: 'sync-job' } };
    testMatch.like(await run('sync', machine, MachineApi), { ok: true });
    testMatch.like(await run('plain', machine, MachineApi), { status: 403 });
    testMatch.like(await run('sync', { claims: user }, MachineApi), { status: 403 });
    testMatch.like(await run('sync', { claims: user, perms: ['sync:run'] }, MachineApi), {
      ok: true,
    });
  });

  test('[security-t126] the security provider may answer the machine test', async () => {
    attachSecurity({ ...base, isMachine: (c) => c['gty'] === 'client-credentials' });
    testMatch.like(await run('sync', { claims: { azp: 'sync-job' } }, MachineApi), {
      status: 403,
    });
    testMatch.like(
      await run('sync', { claims: { azp: 'sync-job', gty: 'client-credentials' } }, MachineApi),
      { ok: true },
    );
  });

  test('[security-t127] @AllowM2m conflicts with the sign-in checks', () => {
    assert.throws(
      () => {
        @Api()
        class Bad {
          @AllowM2m()
          @RequireAcr('high')
          m(): string {
            return 'm';
          }
        }
        // Held at the import, thrown by the start's check (nvl-1016).
        registry.check();
        return Bad;
      },
      testMatch.error({ code: 'leyyo.core.decorator.conflict' }),
    );
  });

  test('[security-t128] @RequireM2m takes a machine token only; a user is refused, whatever granted', async () => {
    testMatch.like(
      await run('internal', { claims: { sub: 'sync-job', azp: 'sync-job' } }, MachineApi),
      { ok: true },
    );
    testMatch.like(await run('internal', { claims: user, perms: ['sync:run'] }, MachineApi), {
      status: 403,
      body: { name: 'leyyo.security.UserTokenDeniedError' },
    });
    attachSecurity({ ...base, isMachine: (c) => c['gty'] === 'client-credentials' });
    testMatch.like(
      await run('internal', { claims: { sub: 'sync-job', azp: 'sync-job' } }, MachineApi),
      { status: 403, body: { name: 'leyyo.security.UserTokenDeniedError' } },
    );
  });

  test('[security-t129] @RequireM2m conflicts with @DenyM2m and the sign-in checks', () => {
    for (const other of [DenyM2m(), MaxAuthAge(60)]) {
      assert.throws(
        () => {
          @Api()
          class Bad {
            @RequireM2m()
            @other
            m(): string {
              return 'm';
            }
          }
          registry.check();
          return Bad;
        },
        testMatch.error({ code: 'leyyo.core.decorator.conflict' }),
      );
    }
  });

  test('[security-t130] a call without claims is never a machine: @AllowM2m and @RequireM2m refuse it', async () => {
    testMatch.like(await run('sync', {}, AnonApi), { status: 403 });
    testMatch.like(await run('internal', {}, AnonApi), {
      status: 403,
      body: { name: 'leyyo.security.UserTokenDeniedError' },
    });
  });

  test('[security-t131] at start a rule on the caller needs @Authenticate in its chain', () => {
    const check = extension('leyyo.security.Authenticate');
    // The class's @LoadPermissions is found first; its methods' @HasPermission is the same mistake.
    assert.throws(
      check,
      testMatch.error({
        code: 'leyyo.security.auth.no-authentication',
        params: { where: 'AnonApi' },
      }),
    );
    pipeline.use(registry.get(Authenticate));
    try {
      check();
      @Api()
      class OpenApi {
        @Get('/opened')
        @Public()
        @HasPermission('sync:run')
        opened(): string {
          return 'opened';
        }
      }
      assert.throws(
        check,
        testMatch.error({
          params: { where: 'OpenApi.opened' },
        }),
      );
      assert.equal(OpenApi.name, 'OpenApi');
    } finally {
      pipeline.$testReset();
    }
  });

  test('[security-t132] a token without sub is no machine, unless SECURITY_IS_SUBLESS_MACHINE is on', async () => {
    const subless = { claims: { azp: 'sync-job' } };
    testMatch.like(await run('internal', subless, MachineApi), {
      status: 403,
      body: { name: 'leyyo.security.UserTokenDeniedError' },
    });
    testMatch.like(await run('sync', subless, MachineApi), { status: 403 });
    const load = (env: Record<string, string>): void => {
      config.$testReset();
      config.load({ sources: [envSource({ env: { SECURITY_RESOURCE_ID: 'orders', ...env } })] });
    };
    load({ SECURITY_IS_SUBLESS_MACHINE: 'true' });
    try {
      testMatch.like(await run('internal', subless, MachineApi), { ok: true });
      testMatch.like(await run('sync', subless, MachineApi), { ok: true });
    } finally {
      load({});
    }
  });
});
