import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import type { DeveloperError } from '@leyyo/core';
import {
  AUTH_CLAIMS,
  compileHandler,
  Container,
  GROUPS,
  PERMISSIONS,
  PipelineSettings,
  registry,
  ROLES,
  type AnyClass,
} from '@leyyo/core';
import {
  Authenticate,
  CheckAudience,
  CheckIssuer,
  DenyGroup,
  DenyRole,
  HasGroup,
  HasPermission,
  HasRole,
  LoadPermissions,
  Public,
  RequireScope,
} from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('security-test');

interface Raw {
  readonly token?: Record<string, unknown>;
  readonly perms?: string[];
  readonly roles?: string[];
  readonly groups?: string[];
}

registry.get(Authenticate).setCallback((ctx) => {
  const claims = (ctx.raw as Raw | undefined)?.token;
  if (claims === undefined) {
    return false;
  }
  ctx.set(AUTH_CLAIMS, claims);
  return true;
});
registry.get(LoadPermissions).setCallback((ctx) => {
  const raw = ctx.raw as Raw;
  ctx.set(PERMISSIONS, raw.perms ?? []);
  ctx.set(ROLES, raw.roles ?? []);
  // User groups come with the permissions, never from the token by default.
  ctx.set(GROUPS, raw.groups ?? []);
  return true;
});

@Api()
@Authenticate()
@CheckIssuer('https://id.leyyo.com')
@LoadPermissions()
class OrderApi {
  @Get('/orders')
  @HasPermission('orders.read', 'orders.admin')
  @HasPermission('reports.view')
  @DenyGroup('suspended')
  list(): string {
    return 'orders';
  }

  @Get('/scoped')
  @CheckAudience('orders-api')
  @RequireScope('orders:read')
  scoped(): string {
    return 'scoped';
  }

  @Get('/reports')
  @HasRole('auditor', 'admin')
  @DenyRole('guest')
  @HasGroup('finance')
  reports(): string {
    return 'reports';
  }

  @Get('/health')
  @Public()
  health(): string {
    return 'up';
  }
}

function run(
  member: string,
  raw: Raw | undefined,
  settings = new PipelineSettings(),
  cls: AnyClass = OrderApi,
) {
  return invokeHandler(cls, member, raw, settings);
}

const token = { iss: 'https://id.leyyo.com', aud: ['orders-api'], scope: 'orders:read x' };

describe('[2.1] security chain', () => {
  test('[2.1.1] runs authentication, claim checks, permission loading and rules in order', async () => {
    const plan = compileHandler(OrderApi, 'list', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    testMatch.same(
      plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, '')),
      [
        'Authenticate',
        'CheckIssuer',
        'LoadPermissions',
        'HasPermission',
        'HasPermission',
        'DenyGroup',
      ],
    );
    testMatch.like(await run('list', { token, perms: ['orders.read', 'reports.view'] }), {
      ok: true,
      body: 'orders',
    });
  });

  test('[2.1.2] answers 401 without credentials or with a foreign issuer', async () => {
    testMatch.like(await run('list', undefined), {
      status: 401,
      body: {
        name: 'leyyo.core.UnauthorizedError',
        params: { middleware: 'leyyo.security.Authenticate' },
      },
    });
    testMatch.like(await run('list', { token: { iss: 'https://evil.example' } }), {
      status: 401,
    });
  });

  test('[2.1.3] or within a decorator, and between stacked ones, deny wins', async () => {
    const both = ['orders.admin', 'reports.view'];
    assert.equal((await run('list', { token, perms: both })).ok, true);
    testMatch.like(await run('list', { token, perms: ['orders.admin'] }), {
      status: 403,
      body: {
        name: 'leyyo.core.ForbiddenError',
        params: { middleware: 'leyyo.security.HasPermission' },
      },
    });
    testMatch.like(await run('list', { token, perms: both, groups: ['suspended'] }), {
      status: 403,
    });
  });

  test('[2.1.4] checks audience and scopes from the claims', async () => {
    assert.equal((await run('scoped', { token })).ok, true);
    assert.equal((await run('scoped', { token: { ...token, aud: 'other' } })).ok, false);
    assert.equal((await run('scoped', { token: { ...token, scope: 'x' } })).ok, false);
    assert.equal(
      (await run('scoped', { token: { ...token, scope: undefined, scp: ['orders:read'] } })).ok,
      true,
    );
  });

  test('[2.1.5] @Public drops the security middleware of the class and the app', async () => {
    const settings = new PipelineSettings().use(registry.get(Authenticate));
    testMatch.like(await run('health', undefined, settings), { ok: true, body: 'up' });
  });

  test('[2.1.6] refuses an empty value list and keeps a set callback', () => {
    let error: unknown;
    try {
      HasPermission();
    } catch (e) {
      error = e;
    }
    assert.equal((error as DeveloperError).code, 'leyyo.security.auth.no-values');
    // A default callback may be replaced once; then it is set.
    registry.get(RequireScope).setCallback(() => true);
    assert.throws(
      () => {
        registry.get(RequireScope).setCallback(() => true);
      },
      { message: /already has a callback/ },
    );
    registry.get(RequireScope).$testSetCallback(undefined);
  });

  test('[2.1.7] roles and user groups come with the permissions; group rules run after loading them', async () => {
    const plan = compileHandler(OrderApi, 'reports', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    testMatch.same(
      plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, '')),
      ['Authenticate', 'CheckIssuer', 'LoadPermissions', 'HasRole', 'DenyRole', 'HasGroup'],
    );
    const finance = { token, groups: ['finance'] };
    testMatch.like(await run('reports', { ...finance, roles: ['auditor'] }), {
      ok: true,
      body: 'reports',
    });
    testMatch.like(await run('reports', { ...finance, roles: ['viewer'] }), { status: 403 });
    testMatch.like(await run('reports', { ...finance, roles: ['admin', 'guest'] }), {
      status: 403,
    });
    testMatch.like(await run('reports', { token, roles: ['admin'], groups: ['sales'] }), {
      status: 403,
    });
  });
});

describe('[2.2] contexts', () => {
  test('[2.2.1] the security middleware takes part in MQTT calls, which carry an outside caller', () => {
    assert.ok(
      (registry.get(Authenticate) as { contexts?: readonly string[] }).contexts?.includes('mqtt'),
    );
  });
});
