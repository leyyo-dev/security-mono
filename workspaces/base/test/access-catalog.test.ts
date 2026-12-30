import { afterEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  callEndpointTool,
  config,
  defineUnit,
  Dto,
  Field,
  Fqn,
  hub,
  hubSigning,
  Lifecycle,
  Container,
  Output,
  pipeline,
  Registry,
  registry,
  testResets,
} from '@leyyo/core';
import { MemoryHub } from '@leyyo/common-testing';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  accessCatalog,
  Authenticate,
  CanView,
  DenyRole,
  DenyUpdate,
  Gate,
  gates,
  HasPermission,
  LoadPermissions,
  permissionEvaluation,
  Public,
  RequireScope,
  Resource,
  type AccessCheck,
  type AccessDeclaration,
} from '@leyyo/security';
import { attachSecurity, httpFixture } from './support.ts';

const { Api, Get } = httpFixture('access-catalog-test');

permissionEvaluation.$testUseProject('shop');

@Api()
@Authenticate()
@LoadPermissions()
@Resource('voucher')
@HasPermission('read')
class VoucherApi {
  @Get('/vouchers')
  @RequireScope('vouchers')
  @Output('string')
  list(): string {
    return 'list';
  }

  @Get('/vouchers/confirm')
  @HasPermission('confirm', 'this:approve')
  @DenyRole('trainee')
  @Gate('work-hours')
  @Output('string')
  confirm(): string {
    return 'confirm';
  }

  @Get('/vouchers/health')
  @Public()
  @Output('string')
  health(): string {
    return 'health';
  }
}

@Dto()
class VoucherDto {
  @Field('number')
  @CanView({ permission: ['amount.read'], group: ['finance'] })
  @DenyUpdate({ role: ['trainee'] })
  amount?: number;
}

const find = (kind: string, name: string, list = accessCatalog.list()): AccessCheck | undefined =>
  list.find((c) => c.kind === kind && c.name === name);

const handlersOf = (check: AccessCheck | undefined): string[] =>
  (check?.endpoints ?? []).map((e) => e.handler);

afterEach(async () => {
  vi.useRealTimers();
  await hub.stop();
  hubSigning.$testReset();
  callEndpointTool.registerSource('http', 'server', () => []);
  config.$testReset();
  await testResets.$testRun();
  permissionEvaluation.$testUseProject('shop');
});

describe('the catalog of what the application checks', () => {
  test('[security-t431] each check once with every handler and field that asks it, as the handler runs it', () => {
    assert.ok(VoucherDto.name === 'VoucherDto' && VoucherApi.name === 'VoucherApi');
    // The rule of the class stands in front of its handlers, but not of the public one.
    const read = find('permission', 'read');
    assert.equal(read?.resource, 'voucher');
    testMatch.same(handlersOf(read), ['VoucherApi.confirm', 'VoucherApi.list']);
    testMatch.same(handlersOf(find('permission', 'confirm')), ['VoucherApi.confirm']);
    // `this:` is asked on the project, whatever the resource of the class.
    assert.equal(find('permission', 'approve')?.resource, 'shop');
    testMatch.same(handlersOf(find('scope', 'vouchers')), ['VoucherApi.list']);
    testMatch.same(handlersOf(find('gate', 'work-hours')), ['VoucherApi.confirm']);
    testMatch.like(find('role', 'trainee'), {
      isDenied: true,
      endpoints: [{ handler: 'VoucherApi.confirm', context: 'http' }],
      fields: [{ field: 'VoucherDto.amount', operation: 'update' }],
    });
    testMatch.same(find('group', 'finance')?.fields, [
      { field: 'VoucherDto.amount', operation: 'view' },
    ]);
    assert.equal(find('permission', 'amount.read')?.isDenied, undefined);
  });

  test('[security-t432] a mounted route gives its method and path; pipeline.use counts; a check asked in code is added', () => {
    callEndpointTool.registerSource('http', 'server', () => [
      {
        area: 'http',
        tech: 'memory',
        role: 'server',
        method: 'GET',
        target: '/shop/vouchers',
        handler: 'VoucherApi.list',
      },
    ]);
    testMatch.same(find('scope', 'vouchers')?.endpoints, [
      { handler: 'VoucherApi.list', context: 'http', method: 'GET', target: '/shop/vouchers' },
    ]);
    pipeline.use(registry.get(RequireScope), ['shop-api']);
    testMatch.same(handlersOf(find('scope', 'shop-api')), [
      'VoucherApi.confirm',
      'VoucherApi.list',
    ]);
    accessCatalog.add({ kind: 'permission', name: 'export', resource: 'report' });
    accessCatalog.add({ kind: 'permission', name: 'export', resource: 'report' });
    const added = accessCatalog.list().filter((c) => c.name === 'export');
    testMatch.same(added, [
      { kind: 'permission', name: 'export', resource: 'report', endpoints: [], fields: [] },
    ]);
  });

  test('[security-t433] the service declares its checks when the hub starts, also with the revocations off', async () => {
    config.load({ sources: [testTool.source({})] });
    const central = MemoryHub.create();
    hub.use(central.transport());
    await hub.start();
    const sent = central.sent.filter((s) => s.channel === 'security.declared');
    assert.equal(sent.length, 1);
    const data = sent[0]?.data as AccessDeclaration;
    testMatch.same(handlersOf(find('permission', 'confirm', [...data.checks])), [
      'VoucherApi.confirm',
    ]);
    testMatch.same([data.gates, data.unread], [[], []]);
    assert.equal(central.consumed.has('security.revoked'), false);
  });

  test('[security-t434] a class loaded later is declared too, once for the unit', async () => {
    config.load({ sources: [testTool.source({})] });
    attachSecurity({ authenticate: () => true, loadPermissions: () => ({}) });
    const central = MemoryHub.create();
    hub.use(central.transport());
    gates.register('work-hours', () => true);
    const container = new Container({ classes: (cls) => cls.name.startsWith('LateVoucher') });
    const lifecycle = new Lifecycle({ container, registry: new Registry() });
    await lifecycle.start();
    const declared = (): AccessDeclaration[] =>
      central.sent
        .filter((s) => s.channel === 'security.declared')
        .map((s) => s.data as AccessDeclaration);
    try {
      assert.equal(find('permission', 'archive', [...(declared()[0]?.checks ?? [])]), undefined);
      await defineUnit('access-catalog-test.Late', {
        entries: {
          'access-catalog-test.LateVoucherApi': () => {
            @Fqn('access-catalog-test.LateVoucherApi')
            @Api()
            @Authenticate()
            @LoadPermissions()
            class LateVoucherApi {
              @Get('/vouchers/archive')
              @HasPermission('archive')
              @Output('string')
              archive(): string {
                return 'archive';
              }
            }
            return Promise.resolve(LateVoucherApi);
          },
        },
      }).load({ container, lifecycle });
      await vi.waitFor(
        () => {
          assert.equal(declared().length, 2);
        },
        { timeout: 3_000 },
      );
      testMatch.same(
        handlersOf(find('permission', 'archive', [...(declared()[1]?.checks ?? [])])),
        ['LateVoucherApi.archive'],
      );
    } finally {
      await lifecycle.stop();
    }
  });
});
