import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import type { DeveloperError } from '@leyyo/core';
import {
  AUTH_CLAIMS,
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  Output,
  PipelineSettings,
  registry,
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
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('security-test');

interface Raw {
  readonly token?: Record<string, unknown>;
  readonly perms?: string[];
  readonly roles?: string[];
  readonly groups?: string[];
}

attachSecurity({
  authenticate: (ctx) => {
    const claims = (ctx.raw as Raw | undefined)?.token;
    if (claims === undefined) {
      return false;
    }
    ctx.set(AUTH_CLAIMS, claims);
    return true;
  },
  // User groups come with the permissions, never from the token by default.
  loadPermissions: (ctx) => {
    const raw = ctx.raw as Raw;
    return { permissions: raw.perms ?? [], roles: raw.roles ?? [], groups: raw.groups ?? [] };
  },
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
  @Output('string')
  list(): string {
    return 'orders';
  }

  @Get('/scoped')
  @CheckAudience('orders-api')
  @RequireScope('orders:read')
  @Output('string')
  scoped(): string {
    return 'scoped';
  }

  @Get('/reports')
  @HasRole('auditor', 'admin')
  @DenyRole('guest')
  @HasGroup('finance')
  @Output('string')
  reports(): string {
    return 'reports';
  }

  @Get('/health')
  @Public()
  @Output('string')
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

describe('security chain', () => {
  test('[security-t106] runs authentication, claim checks, permission loading and rules in order', async () => {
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

  test('[security-t107] answers 401 without credentials or with a foreign issuer', async () => {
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

  test('[security-t108] or within a decorator, and between stacked ones, deny wins', async () => {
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

  test('[security-t109] checks audience and scopes from the claims', async () => {
    assert.equal((await run('scoped', { token })).ok, true);
    assert.equal((await run('scoped', { token: { ...token, aud: 'other' } })).ok, false);
    assert.equal((await run('scoped', { token: { ...token, scope: 'x' } })).ok, false);
    assert.equal(
      (await run('scoped', { token: { ...token, scope: undefined, scp: ['orders:read'] } })).ok,
      true,
    );
  });

  test('[security-t110] @Public drops the security middleware of the class and the app', async () => {
    const settings = new PipelineSettings().use(registry.get(Authenticate));
    testMatch.like(await run('health', undefined, settings), { ok: true, body: 'up' });
  });

  test('[security-t111] refuses an empty value list and a callback of its own', () => {
    let error: unknown;
    try {
      HasPermission();
    } catch (e) {
      error = e;
    }
    assert.equal((error as DeveloperError).code, 'leyyo.security.auth.no-values');
    // The security provider decides; a callback of the application cannot replace it.
    assert.throws(
      () => {
        registry.get(RequireScope).setCallback(() => true);
      },
      { message: /already has a callback/ },
    );
  });

  test('[security-t112] roles and user groups come with the permissions; group rules run after loading them', async () => {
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

describe('contexts', () => {
  test('[security-t113] the security middleware takes part in MQTT calls, which carry an outside caller', () => {
    assert.ok(
      (registry.get(Authenticate) as { contexts?: readonly string[] }).contexts?.includes('mqtt'),
    );
  });

  test('[security-t265] the security checks sit on a tool class of an MCP server (context mcp)', async () => {
    // @leyyo/llm-mcp defines the context itself; defining it again changes nothing.
    registry.defineContext('mcp');
    const hostDef = defineHost({ fqn: 'security-test.McpTools', context: 'mcp' });
    const toolDef = defineEndpoint({ fqn: 'security-test.McpTool', context: 'mcp' });
    const McpTools = hostDef.factory(() => hostDef.decorate());
    const Tool = toolDef.factory(() => toolDef.decorate());

    @McpTools()
    @Authenticate()
    @LoadPermissions()
    class OrderTools {
      @Tool()
      @HasRole('agent')
      @Output('string')
      cancel(): string {
        return 'cancelled';
      }
    }

    assert.ok(
      (registry.get(Authenticate) as { contexts?: readonly string[] }).contexts?.includes('mcp'),
    );
    const token = { sub: 'u1' };
    testMatch.like(await invokeHandler(OrderTools, 'cancel', { token, roles: ['agent'] }), {
      ok: true,
      body: 'cancelled',
    });
    testMatch.like(await invokeHandler(OrderTools, 'cancel', { token, roles: ['viewer'] }), {
      status: 403,
    });
    testMatch.like(await invokeHandler(OrderTools, 'cancel', {}), { status: 401 });
  });
});
