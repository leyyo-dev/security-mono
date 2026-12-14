import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  AUTH_SCHEME,
  provider,
  compileHandler,
  Container,
  Output,
  PipelineSettings,
  systemInfo,
  token,
  type HandlerContext,
} from '@leyyo/core';
import { HasPermission, LoadPermissions, permissionEvaluation, Resource } from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('permission-test');

interface Raw {
  readonly perms?: string[];
}

const loadPermissions = (ctx: HandlerContext) => ({
  permissions: (ctx.raw as Raw | undefined)?.perms ?? [],
});
attachSecurity({ loadPermissions });

@Api()
@Resource('voucher')
@LoadPermissions()
class VoucherApi {
  @Get('/confirm')
  @HasPermission('confirm')
  @Output('string')
  confirm(): string {
    return 'confirmed';
  }
}

@Api()
@LoadPermissions()
class PlainApi {
  @Get('/update')
  @HasPermission('invoice:update')
  @Output('string')
  update(): string {
    return 'updated';
  }
}

async function call(cls: typeof VoucherApi | typeof PlainApi, member: string, perms: string[]) {
  return invokeHandler(cls, member, { perms });
}

afterEach(() => {
  permissionEvaluation.$testReset();
  attachSecurity({ loadPermissions });
});

describe('permission evaluation', () => {
  test('[security-t64] under @Resource a value is an action on it; glo: covers every resource', async () => {
    testMatch.like(await call(VoucherApi, 'confirm', ['voucher:confirm']), { ok: true });
    testMatch.like(await call(VoucherApi, 'confirm', ['glo:confirm']), { ok: true });
    testMatch.like(await call(VoucherApi, 'confirm', ['invoice:confirm']), { status: 403 });
  });

  test('[security-t65] without @Resource the value is compared as it is', async () => {
    testMatch.like(await call(PlainApi, 'update', ['invoice:update']), { ok: true });
    testMatch.like(await call(PlainApi, 'update', ['voucher:update']), { status: 403 });
  });

  test('[security-t66] the security provider of a product answers; it reads the call', () => {
    const VERBS = token<Record<string, readonly string[]>>('permission-test.Verbs');
    attachSecurity({
      loadPermissions,
      hasPermission: (action, resource, scope) =>
        (scope.find(VERBS)?.[resource ?? ''] ?? []).includes(action),
    });
    asl.run('http', () => {
      asl.set(VERBS, { voucher: ['confirm'] });
      assert.equal(permissionEvaluation.allows('confirm', 'voucher', asl), true);
      assert.equal(permissionEvaluation.allows('rollback', 'voucher', asl), false);
      // `denyPermission` asks `hasPermission` by default.
      assert.equal(permissionEvaluation.denies('confirm', 'voucher', asl), true);
    });
  });

  test('[security-t244] without a provider a deny asks denyPermission, which fails closed on grants never loaded', () => {
    provider.$testClear('security');
    asl.run('http', () => {
      asl.set(AUTH_SCHEME, 'jwt');
      assert.throws(
        () => permissionEvaluation.denies('confirm', 'voucher', asl),
        testMatch.error({ code: 'leyyo.security.auth.grants-not-loaded' }),
      );
    });
  });

  test('[security-t67] @Resource needs a name', () => {
    assert.throws(() => Resource(''), testMatch.error({ code: 'leyyo.security.resource.no-name' }));
  });

  test('[security-t68] this:<action> is an action on the project group, whatever the @Resource', async () => {
    permissionEvaluation.$testUseProject('gateway');
    @Api()
    @Resource('voucher')
    @LoadPermissions()
    class GroupApi {
      @Get('/immutable')
      @HasPermission('this:set-immutable')
      @Output('string')
      set(): string {
        return 'set';
      }
    }
    const invoke = (perms: string[]) =>
      compileHandler(GroupApi, 'set', {
        container: new Container({ classes: [GroupApi] }),
        pipeline: new PipelineSettings(),
      }).invoke({ perms });
    testMatch.like(await invoke(['gateway:set-immutable']), { ok: true });
    testMatch.like(await invoke(['glo:set-immutable']), { ok: true });
    testMatch.like(await invoke(['voucher:set-immutable']), { status: 403 });
    testMatch.like(await invoke(['this:set-immutable']), { status: 403 });
    assert.equal(permissionEvaluation.resolve('this:set-immutable'), 'gateway:set-immutable');
    assert.equal(permissionEvaluation.resolve('invoice:update'), 'invoice:update');
  });

  test('[security-t69] a product evaluator gets the action and the project group of this:', () => {
    permissionEvaluation.$testUseProject('gateway');
    const asked: (string | undefined)[][] = [];
    attachSecurity({
      hasPermission: (action, resource) => {
        asked.push([action, resource]);
        return true;
      },
    });
    asl.run('http', () => {
      assert.equal(permissionEvaluation.allows('this:sync', 'voucher', asl), true);
    });
    testMatch.same(asked, [['sync', 'gateway']]);
  });

  test('[security-t70] this: without a project group fails at start, when the decorator is applied', () => {
    permissionEvaluation.$testUseProject(undefined);
    assert.equal(permissionEvaluation.project, undefined);
    assert.throws(
      () => {
        @Api()
        class NoGroupApi {
          @Get('/sync')
          @HasPermission('this:sync')
          sync(): string {
            return 'synced';
          }
        }
        return NoGroupApi;
      },
      testMatch.error({ code: 'leyyo.security.permission.no-project' }),
    );
    assert.throws(
      () => permissionEvaluation.resolve('this:sync'),
      testMatch.error({ code: 'leyyo.security.permission.no-project' }),
    );
  });

  test('[security-t71] the project group comes from systemInfo of @leyyo/core', () => {
    assert.equal(permissionEvaluation.project, systemInfo.project);
  });
});
