import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  compileHandler,
  Container,
  PERMISSIONS,
  PipelineSettings,
  registry,
  systemInfo,
  token,
} from '@leyyo/core';
import { HasPermission, LoadPermissions, permissionEvaluation, Resource } from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('permission-test');

interface Raw {
  readonly perms?: string[];
}

registry.get(LoadPermissions).setCallback((ctx) => {
  ctx.set(PERMISSIONS, (ctx.raw as Raw | undefined)?.perms ?? []);
  return true;
});

@Api()
@Resource('voucher')
@LoadPermissions()
class VoucherApi {
  @Get('/confirm')
  @HasPermission('confirm')
  confirm(): string {
    return 'confirmed';
  }
}

@Api()
@LoadPermissions()
class PlainApi {
  @Get('/update')
  @HasPermission('invoice:update')
  update(): string {
    return 'updated';
  }
}

async function call(cls: typeof VoucherApi | typeof PlainApi, member: string, perms: string[]) {
  return invokeHandler(cls, member, { perms });
}

afterEach(() => {
  permissionEvaluation.$testReset();
});

describe('[7.1] permission evaluation', () => {
  test('[7.1.1] under @Resource a value is an action on it; glo: covers every resource', async () => {
    testMatch.like(await call(VoucherApi, 'confirm', ['voucher:confirm']), { ok: true });
    testMatch.like(await call(VoucherApi, 'confirm', ['glo:confirm']), { ok: true });
    testMatch.like(await call(VoucherApi, 'confirm', ['invoice:confirm']), { status: 403 });
  });

  test('[7.1.2] without @Resource the value is compared as it is', async () => {
    testMatch.like(await call(PlainApi, 'update', ['invoice:update']), { ok: true });
    testMatch.like(await call(PlainApi, 'update', ['voucher:update']), { status: 403 });
  });

  test('[7.1.3] a product sets its own evaluator once; it reads the call', () => {
    const VERBS = token<Record<string, readonly string[]>>('permission-test.Verbs');
    permissionEvaluation.use((action, resource, scope) =>
      (scope.find(VERBS)?.[resource ?? ''] ?? []).includes(action),
    );
    assert.equal(permissionEvaluation.isDefault, false);
    asl.run('http', () => {
      asl.set(VERBS, { voucher: ['confirm'] });
      assert.equal(permissionEvaluation.allows('confirm', 'voucher', asl), true);
      assert.equal(permissionEvaluation.allows('rollback', 'voucher', asl), false);
    });
    assert.throws(
      () => {
        permissionEvaluation.use(() => true);
      },
      testMatch.error({
        code: 'leyyo.security.permission.evaluator-set',
      }),
    );
  });

  test('[7.1.4] @Resource needs a name', () => {
    assert.throws(() => Resource(''), testMatch.error({ code: 'leyyo.security.resource.no-name' }));
  });

  test('[7.1.5] this:<action> is an action on the project group, whatever the @Resource', async () => {
    permissionEvaluation.$testUseProject('gateway');
    @Api()
    @Resource('voucher')
    @LoadPermissions()
    class GroupApi {
      @Get('/immutable')
      @HasPermission('this:set-immutable')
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

  test('[7.1.6] a product evaluator gets the action and the project group of this:', () => {
    permissionEvaluation.$testUseProject('gateway');
    const asked: (string | undefined)[][] = [];
    permissionEvaluation.use((action, resource) => {
      asked.push([action, resource]);
      return true;
    });
    asl.run('http', () => {
      assert.equal(permissionEvaluation.allows('this:sync', 'voucher', asl), true);
    });
    testMatch.same(asked, [['sync', 'gateway']]);
  });

  test('[7.1.7] this: without a project group fails at start, when the decorator is applied', () => {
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

  test('[7.1.8] the project group comes from systemInfo of @leyyo/core', () => {
    assert.equal(permissionEvaluation.project, systemInfo.project);
  });
});
