import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  Container,
  Field,
  GROUPS,
  lifecycleExtensions,
  Output,
  PERMISSIONS,
  provider,
  registry,
  ROLES,
  type HandlerContext,
} from '@leyyo/core';
import {
  Authenticate,
  CredentialsInvalidError,
  DenyGroup,
  Gate,
  gates,
  HasRole,
  LoadPermissions,
  LoadSubject,
  PlainSecurityProvider,
  SecurityProvider,
  CanView,
  fieldAccess,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler, testScheme } from './support.ts';

const { Api, Get } = httpFixture('provider-test');

type Raw = Record<string, unknown>;

const authenticate = (ctx: HandlerContext): boolean => {
  ctx.set(AUTH_CLAIMS, { sub: 'u1' });
  return (ctx.raw as Raw | undefined)?.['anonymous'] !== true;
};

@Api()
@Authenticate()
@LoadPermissions()
class ReportApi {
  @Get('/reports')
  @HasRole('analyst')
  @DenyGroup('suspended')
  @Output('string')
  list(): string {
    return 'reports';
  }

  @Get('/grants')
  @Output('string')
  grants(): string {
    return [
      asl.find(PERMISSIONS)?.join(',') ?? '-',
      asl.find(ROLES)?.join(',') ?? '-',
      asl.find(GROUPS)?.join(',') ?? '-',
    ].join('/');
  }

  @Get('/export')
  @Gate('office')
  @Output('string')
  export(): string {
    return 'export';
  }
}

@Api()
@Authenticate()
class ProfileApi {
  @Get('/profile')
  @LoadSubject()
  @Output('string')
  profile(): string {
    return 'profile';
  }
}

@Api()
@Authenticate()
class PingApi {
  @Get('/ping')
  @Output('string')
  ping(): string {
    return 'pong';
  }
}

class Report {
  @Field('string') @CanView({ role: ['analyst'] }) body!: string;
}

/** Runs the start check of an extension of this package by its name. */
function atStart(name: string): () => void {
  return () => {
    lifecycleExtensions
      .list()
      .find((e) => e.name === name)
      ?.attach(new Container({ classes: [] }));
  };
}

afterEach(() => {
  provider.$testClear('security');
  gates.$testReset();
});

describe('security area', () => {
  test('[security-t167] one provider in the area; its decorators keep their own callbacks', () => {
    const plain = PlainSecurityProvider.create().attach();
    assert.equal(plain.area, 'security');
    assert.equal(plain.tech, 'plain');
    assert.equal(provider.get(SecurityProvider), plain);
    testMatch.like(provider.report(), { security: 'plain' });
    assert.throws(
      () => PlainSecurityProvider.named('second').attach(),
      testMatch.error({ code: 'leyyo.core.provider.already-defined' }),
    );
    assert.throws(
      () => {
        registry.get(Authenticate).setCallback(() => true);
      },
      testMatch.error({ code: 'leyyo.core.middleware.callback-set' }),
    );
  });

  test('[security-t168] the schemes of .security() join the provider and the default schemes', async () => {
    const plain = PlainSecurityProvider.create()
      .security({
        defaultSchemes: ['partner'],
        schemes: { partner: testScheme(() => true), tool: testScheme(() => false) },
      })
      .attach();
    testMatch.same([...plain.schemeMap.keys()], ['partner', 'tool']);
    testMatch.same(plain.defaultSchemes, ['partner']);
    testMatch.like(await invokeHandler(PingApi, 'ping', {}), { ok: true, body: 'pong' });
  });

  test('[security-t169] a security decorator in use without a provider fails at start and on the call', async () => {
    assert.throws(
      atStart('leyyo.security.auth-schemes'),
      testMatch.error({
        code: 'leyyo.security.provider.none',
        params: { decorator: 'Authenticate' },
      }),
    );
    testMatch.like(await invokeHandler(ProfileApi, 'profile', {}), { ok: false, status: 500 });
    attachSecurity({ authenticate });
    atStart('leyyo.security.auth-schemes')();
  });
});

describe('answers of the provider', () => {
  test('[security-t170] @LoadPermissions needs an answer: checked at start; false is 403, the given lists are written', async () => {
    attachSecurity({ authenticate });
    assert.throws(
      atStart('leyyo.security.Authenticate'),
      testMatch.error({
        code: 'leyyo.security.provider.missing-hook',
        params: { method: 'loadPermissions' },
      }),
    );
    attachSecurity({
      authenticate,
      loadPermissions: (ctx) =>
        (ctx.raw as Raw)['denied'] === true ? false : { permissions: ['r:see'] },
    });
    atStart('leyyo.security.Authenticate')();
    testMatch.like(await invokeHandler(ReportApi, 'grants', {}), { ok: true, body: 'r:see/-/-' });
    testMatch.like(await invokeHandler(ReportApi, 'grants', { denied: true }), { status: 403 });
    testMatch.like(await invokeHandler(ReportApi, 'grants', { anonymous: true }), { status: 401 });
  });

  test('[security-t171] @LoadSubject needs an answer: checked at start; false is 403', async () => {
    attachSecurity({ authenticate, loadPermissions: () => ({}) });
    assert.throws(
      atStart('leyyo.security.LoadSubject'),
      testMatch.error({
        code: 'leyyo.security.provider.missing-hook',
        params: { method: 'loadSubject', decorator: 'LoadSubject' },
      }),
    );
    attachSecurity({ authenticate, loadPermissions: () => ({}), loadSubject: () => false });
    atStart('leyyo.security.LoadSubject')();
    testMatch.like(await invokeHandler(ProfileApi, 'profile', {}), { status: 403 });
  });

  test('[security-t172] the role and group answers decide the endpoint rules and the field rules alike', async () => {
    const grants = { roles: ['ANALYST'], groups: ['Suspended'] };
    // Names compared without case, as an identity provider may write them.
    const holds = (wanted: readonly string[], held: readonly string[] | undefined): boolean =>
      wanted.some((w) => (held ?? []).some((h) => h.toLowerCase() === w.toLowerCase()));
    attachSecurity({
      authenticate,
      loadPermissions: (ctx) =>
        (ctx.raw as Raw)['member'] === true ? { roles: grants.roles } : grants,
      hasRole: (roles, scope) => holds(roles, scope.find(ROLES)),
      hasGroup: (groups, scope) => holds(groups, scope.find(GROUPS)),
    });
    testMatch.like(await invokeHandler(ReportApi, 'list', {}), { status: 403 });
    testMatch.like(await invokeHandler(ReportApi, 'list', { member: true }), {
      ok: true,
      body: 'reports',
    });
    assert.equal(fieldAccess.canView(Report, 'body', { roles: ['Analyst'] }), true);
    assert.equal(fieldAccess.canView(Report, 'body', { roles: ['viewer'] }), false);
  });

  test('[security-t173] the gates of the provider serve @Gate; the same name registered too fails at start', async () => {
    attachSecurity({
      authenticate,
      loadPermissions: () => ({ roles: ['analyst'] }),
      gates: () => ({ office: (q) => q.scope.find(AUTH_CLAIMS)?.['sub'] === 'u1' }),
    });
    assert.equal(gates.has('office'), true);
    testMatch.like(await invokeHandler(ReportApi, 'export', {}), { ok: true, body: 'export' });
    atStart('leyyo.security.GateHandler')();
    gates.register('office', () => true);
    assert.throws(
      atStart('leyyo.security.GateHandler'),
      testMatch.error({ code: 'leyyo.security.gate.gate-set' }),
    );
  });

  test('[security-t174] a scheme of .security() refuses a wrong credential with its own error', async () => {
    attachSecurity(
      { loadPermissions: () => ({ roles: ['analyst'] }) },
      {
        defaultSchemes: ['partner'],
        schemes: {
          partner: {
            extract: (ctx) => (ctx.raw as Raw | undefined)?.['key'] as string | undefined,
            verify: (key, ctx) => {
              if (key !== 'k1') {
                throw new CredentialsInvalidError();
              }
              ctx.set(AUTH_CLAIMS, { azp: 'partner' });
            },
          },
        },
      },
    );
    testMatch.like(await invokeHandler(ReportApi, 'grants', { key: 'k1' }), { ok: true });
    testMatch.like(await invokeHandler(ReportApi, 'grants', { key: 'k2' }), {
      status: 401,
      body: { name: 'leyyo.security.CredentialsInvalidError' },
    });
  });
});
