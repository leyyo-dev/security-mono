import { describe, expect, it } from 'vitest';
import type { DeveloperError } from '@leyyo/core';
import {
  AUTH_CLAIMS,
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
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

const hostDef = defineHost({ fqn: 'security-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'security-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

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
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: settings,
  }).invoke(raw);
}

const token = { iss: 'https://id.leyyo.com', aud: ['orders-api'], scope: 'orders:read x' };

describe('[2.1] security chain', () => {
  it('[2.1.1] runs authentication, claim checks, permission loading and rules in order', async () => {
    const plan = compileHandler(OrderApi, 'list', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    expect(plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, ''))).toEqual([
      'Authenticate',
      'CheckIssuer',
      'LoadPermissions',
      'HasPermission',
      'HasPermission',
      'DenyGroup',
    ]);
    expect(await run('list', { token, perms: ['orders.read', 'reports.view'] })).toMatchObject({
      ok: true,
      body: 'orders',
    });
  });

  it('[2.1.2] answers 401 without credentials or with a foreign issuer', async () => {
    expect(await run('list', undefined)).toMatchObject({
      status: 401,
      body: {
        name: 'leyyo.core.UnauthorizedError',
        params: { middleware: 'leyyo.security.Authenticate' },
      },
    });
    expect(await run('list', { token: { iss: 'https://evil.example' } })).toMatchObject({
      status: 401,
    });
  });

  it('[2.1.3] or within a decorator, and between stacked ones, deny wins', async () => {
    const both = ['orders.admin', 'reports.view'];
    expect((await run('list', { token, perms: both })).ok).toBe(true);
    expect(await run('list', { token, perms: ['orders.admin'] })).toMatchObject({
      status: 403,
      body: {
        name: 'leyyo.core.ForbiddenError',
        params: { middleware: 'leyyo.security.HasPermission' },
      },
    });
    expect(await run('list', { token, perms: both, groups: ['suspended'] })).toMatchObject({
      status: 403,
    });
  });

  it('[2.1.4] checks audience and scopes from the claims', async () => {
    expect((await run('scoped', { token })).ok).toBe(true);
    expect((await run('scoped', { token: { ...token, aud: 'other' } })).ok).toBe(false);
    expect((await run('scoped', { token: { ...token, scope: 'x' } })).ok).toBe(false);
    expect(
      (await run('scoped', { token: { ...token, scope: undefined, scp: ['orders:read'] } })).ok,
    ).toBe(true);
  });

  it('[2.1.5] @Public drops the security middleware of the class and the app', async () => {
    const settings = new PipelineSettings().use(registry.get(Authenticate));
    expect(await run('health', undefined, settings)).toMatchObject({ ok: true, body: 'up' });
  });

  it('[2.1.6] refuses an empty value list and keeps a set callback', () => {
    let error: unknown;
    try {
      HasPermission();
    } catch (e) {
      error = e;
    }
    expect((error as DeveloperError).code).toBe('leyyo.security.auth.no-values');
    // A default callback may be replaced once; then it is set.
    registry.get(RequireScope).setCallback(() => true);
    expect(() => {
      registry.get(RequireScope).setCallback(() => true);
    }).toThrow('already has a callback');
    registry.get(RequireScope).$testSetCallback(undefined);
  });

  it('[2.1.7] roles and user groups come with the permissions; group rules run after loading them', async () => {
    const plan = compileHandler(OrderApi, 'reports', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    expect(plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, ''))).toEqual([
      'Authenticate',
      'CheckIssuer',
      'LoadPermissions',
      'HasRole',
      'DenyRole',
      'HasGroup',
    ]);
    const finance = { token, groups: ['finance'] };
    expect(await run('reports', { ...finance, roles: ['auditor'] })).toMatchObject({
      ok: true,
      body: 'reports',
    });
    expect(await run('reports', { ...finance, roles: ['viewer'] })).toMatchObject({ status: 403 });
    expect(await run('reports', { ...finance, roles: ['admin', 'guest'] })).toMatchObject({
      status: 403,
    });
    expect(await run('reports', { token, roles: ['admin'], groups: ['sales'] })).toMatchObject({
      status: 403,
    });
  });
});
