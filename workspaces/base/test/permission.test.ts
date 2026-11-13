import { afterEach, describe, expect, it } from 'vitest';
import {
  asl,
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  PERMISSIONS,
  PipelineSettings,
  registry,
  systemInfo,
  token,
  type DeveloperError,
} from '@leyyo/core';
import { HasPermission, LoadPermissions, permissionEvaluation, Resource } from '@leyyo/security';

const hostDef = defineHost({ fqn: 'permission-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'permission-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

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
  const plan = compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: new PipelineSettings(),
  });
  return plan.invoke({ perms });
}

afterEach(() => {
  permissionEvaluation.$testReset();
});

describe('[7.1] permission evaluation', () => {
  it('[7.1.1] under @Resource a value is an action on it; glo: covers every resource', async () => {
    expect(await call(VoucherApi, 'confirm', ['voucher:confirm'])).toMatchObject({ ok: true });
    expect(await call(VoucherApi, 'confirm', ['glo:confirm'])).toMatchObject({ ok: true });
    expect(await call(VoucherApi, 'confirm', ['invoice:confirm'])).toMatchObject({ status: 403 });
  });

  it('[7.1.2] without @Resource the value is compared as it is', async () => {
    expect(await call(PlainApi, 'update', ['invoice:update'])).toMatchObject({ ok: true });
    expect(await call(PlainApi, 'update', ['voucher:update'])).toMatchObject({ status: 403 });
  });

  it('[7.1.3] a product sets its own evaluator once; it reads the call', () => {
    const VERBS = token<Record<string, readonly string[]>>('permission-test.Verbs');
    permissionEvaluation.use((action, resource, scope) =>
      (scope.find(VERBS)?.[resource ?? ''] ?? []).includes(action),
    );
    expect(permissionEvaluation.isDefault).toBe(false);
    asl.run('http', () => {
      asl.set(VERBS, { voucher: ['confirm'] });
      expect(permissionEvaluation.allows('confirm', 'voucher', asl)).toBe(true);
      expect(permissionEvaluation.allows('rollback', 'voucher', asl)).toBe(false);
    });
    expect(() => {
      permissionEvaluation.use(() => true);
    }).toThrow(
      expect.objectContaining({
        code: 'leyyo.security.permission.evaluator-set',
      }) as DeveloperError,
    );
  });

  it('[7.1.4] @Resource needs a name', () => {
    expect(() => Resource('')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.resource.no-name' }) as DeveloperError,
    );
  });

  it('[7.1.5] this:<action> is an action on the project group, whatever the @Resource', async () => {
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
    expect(await invoke(['gateway:set-immutable'])).toMatchObject({ ok: true });
    expect(await invoke(['glo:set-immutable'])).toMatchObject({ ok: true });
    expect(await invoke(['voucher:set-immutable'])).toMatchObject({ status: 403 });
    expect(await invoke(['this:set-immutable'])).toMatchObject({ status: 403 });
    expect(permissionEvaluation.resolve('this:set-immutable')).toBe('gateway:set-immutable');
    expect(permissionEvaluation.resolve('invoice:update')).toBe('invoice:update');
  });

  it('[7.1.6] a product evaluator gets the action and the project group of this:', () => {
    permissionEvaluation.$testUseProject('gateway');
    const asked: (string | undefined)[][] = [];
    permissionEvaluation.use((action, resource) => {
      asked.push([action, resource]);
      return true;
    });
    asl.run('http', () => {
      expect(permissionEvaluation.allows('this:sync', 'voucher', asl)).toBe(true);
    });
    expect(asked).toEqual([['sync', 'gateway']]);
  });

  it('[7.1.7] this: without a project group fails at start, when the decorator is applied', () => {
    permissionEvaluation.$testUseProject(undefined);
    expect(permissionEvaluation.project).toBeUndefined();
    expect(() => {
      @Api()
      class NoGroupApi {
        @Get('/sync')
        @HasPermission('this:sync')
        sync(): string {
          return 'synced';
        }
      }
      return NoGroupApi;
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.permission.no-project' }) as DeveloperError,
    );
    expect(() => permissionEvaluation.resolve('this:sync')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.permission.no-project' }) as DeveloperError,
    );
  });

  it('[7.1.8] the project group comes from systemInfo of @leyyo/core', () => {
    expect(permissionEvaluation.project).toBe(systemInfo.project);
  });
});
