import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { securityHooks } from '@leyyo/security';

// The output pipeline of leyyo/core asks fieldGuard, which this package fills.
securityHooks.install();
import {
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  Field,
  Fqn,
  GROUPS,
  Key,
  PERMISSIONS,
  PipelineSettings,
  registry,
  ROLES,
  transform,
  type AccessCaller,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  CanClear,
  CanSet,
  CanUpdate,
  CanView,
  DenyClear,
  DenyUpdate,
  DenyView,
  fieldAccess,
  FieldAccessDeniedError,
  LoadPermissions,
  permissionEvaluation,
  Resource,
} from '@leyyo/security';

class Employee {
  @Key() @Field('leyyo.core.Integer') id!: number;
  @Field('string') name!: string;

  @Field('number')
  @CanView({ permission: ['salary.read'], group: ['hr'] })
  @DenyView({ group: ['contractors'] })
  @CanSet({ role: ['hr-admin'] })
  @CanUpdate({ permission: ['salary.write'] })
  @CanClear({ role: ['admin'] })
  salary?: number | undefined;

  @Field('string')
  @CanUpdate({ role: ['hr-admin'] })
  @CanUpdate({ group: ['hr'] })
  @DenyUpdate({ role: ['intern'] })
  title?: string | undefined;
}

class Team {
  @Field('string') name!: string;
  @Field(Employee) lead!: Employee;
}

const employee = (values: Partial<Employee>): Employee => Object.assign(new Employee(), values);

/** A mechanic of a Velo shop; the pay is set by the head office only. */
@Fqn('com.velo.shop.Mechanic')
class Mechanic {
  @Field('string') name!: string;

  @Field('number')
  @CanSet({ role: ['head-office'] })
  @CanUpdate({ role: ['head-office'] })
  @DenyClear({ role: ['shop-manager'] })
  pay?: number | undefined;
}

/** A Velo shop with its mechanics: one at the desk, a team, and one per city of its region. */
@Fqn('com.velo.shop.Shop')
class Shop {
  @Field('string') name!: string;
  @Field('com.velo.shop.Mechanic | undefined') desk?: Mechanic | undefined;
  @Field('com.velo.shop.Mechanic[]') team: Mechanic[] = [];
  @Field('Record<string, com.velo.shop.Mechanic>') byCity: Record<string, Mechanic> = {};
}

const headOffice: AccessCaller = { roles: ['head-office'] };
const shopManager: AccessCaller = { roles: ['shop-manager'] };

const hrAdmin: AccessCaller = { roles: ['hr-admin'] };

describe('[4.1] field rules', () => {
  test('[4.1.1] a change is set, update or clear, never two of them', () => {
    assert.equal(fieldAccess.operationOf(undefined, 5), 'set');
    assert.equal(fieldAccess.operationOf(null, 5), 'set');
    assert.equal(fieldAccess.operationOf(4, 5), 'update');
    assert.equal(fieldAccess.operationOf(4, null), 'clear');
    assert.equal(fieldAccess.operationOf(4, 4), undefined);
    assert.equal(fieldAccess.operationOf(undefined, null), undefined);
    assert.equal(fieldAccess.operationOf({ a: [1] }, { a: [1] }), undefined);
  });

  test('[4.1.2] set only once: a caller with set alone cannot update afterwards', () => {
    testMatch.same(fieldAccess.check(Employee, undefined, { salary: 100 }, hrAdmin), []);
    testMatch.same(
      fieldAccess.check(Employee, employee({ salary: 100 }), { salary: 120 }, hrAdmin),
      ['salary'],
    );
    const writer: AccessCaller = { permissions: ['salary.write'] };
    testMatch.same(
      fieldAccess.check(Employee, employee({ salary: 100 }), { salary: 120 }, writer),
      [],
    );
    // An update right is not a set right.
    testMatch.same(fieldAccess.check(Employee, employee({}), { salary: 120 }, writer), ['salary']);
    testMatch.same(
      fieldAccess.check(Employee, employee({ salary: 100 }), { salary: null }, writer),
      ['salary'],
    );
    testMatch.same(
      fieldAccess.check(
        Employee,
        employee({ salary: 100 }),
        { salary: null },
        { roles: ['admin'] },
      ),
      [],
    );
  });

  test('[4.1.3] stacked allows must all match, a deny wins, absent and unchanged fields pass', () => {
    const before = employee({ title: 'dev', salary: 1 });
    testMatch.same(fieldAccess.check(Employee, before, { title: 'lead' }, hrAdmin), ['title']);
    const hrAdminInHr: AccessCaller = { roles: ['hr-admin'], groups: ['hr'] };
    testMatch.same(fieldAccess.check(Employee, before, { title: 'lead' }, hrAdminInHr), []);
    testMatch.same(
      fieldAccess.check(
        Employee,
        before,
        { title: 'lead' },
        { ...hrAdminInHr, roles: ['hr-admin', 'intern'] },
      ),
      ['title'],
    );
    testMatch.same(fieldAccess.check(Employee, before, { name: 'Ada', salary: 1 }, {}), []);
  });

  test('[4.1.4] authorize throws a 403 of the security group with the field names only', () => {
    const error = testTool.errorOf(() => {
      fieldAccess.authorize(Employee, employee({ salary: 100 }), { salary: 999 }, {});
    });
    assert.ok(error instanceof FieldAccessDeniedError);
    const denied = error;
    assert.equal(denied.group, 'security');
    testMatch.same(denied.params, {
      $status: 403,
      fields: ['salary'],
    });
  });

  test('[4.1.5] responses leave out the fields the caller may not see, nested ones too; logs keep them', () => {
    const team = Object.assign(new Team(), {
      name: 'core',
      lead: employee({ id: 1, name: 'Ada', salary: 100 }),
    });
    const lead = (out: unknown) => (out as { lead: Record<string, unknown> }).lead;
    testMatch.same(lead(transform(team, 'response', { caller: {} })), { id: 1, name: 'Ada' });
    testMatch.same(lead(transform(team, 'response', { caller: { groups: ['hr'] } })), {
      id: 1,
      name: 'Ada',
      salary: 100,
    });
    assert.ok(
      !(
        'salary' in lead(transform(team, 'response', { caller: { groups: ['hr', 'contractors'] } }))
      ),
    );
    testMatch.same(lead(transform(team, 'log'))['salary'], 100);
    assert.equal(fieldAccess.canView(Employee, 'salary', { permissions: ['salary.read'] }), true);
  });

  test('[4.1.6] a key takes no field rules, and a rule needs a value', () => {
    const keyed = () => {
      class Keyed {
        @Key() @CanView({ role: ['admin'] }) id!: number;
      }
      return registry.decoratorsOf(Keyed);
    };
    assert.equal(testTool.codeOf(keyed), 'leyyo.core.decorator.conflict');
    assert.equal(
      testTool.codeOf(() => CanView({})),
      'leyyo.security.field-access.no-values',
    );
  });

  test('[4.1.7] a handler response follows the caller loaded by the security chain', async () => {
    const hostDef = defineHost({ fqn: 'access-test.Api', context: 'http' });
    const Api = hostDef.factory(() => hostDef.decorate());
    const getDef = defineEndpoint<string>({ fqn: 'access-test.Get', context: 'http' });
    const Get = getDef.factory((path: string) => getDef.decorate(path));
    registry.get(LoadPermissions).setCallback((ctx) => {
      const raw = ctx.raw as { perms?: string[] };
      ctx.set(PERMISSIONS, raw.perms ?? []);
      ctx.set(ROLES, []);
      ctx.set(GROUPS, []);
      return true;
    });
    @Api()
    @LoadPermissions()
    class EmployeeApi {
      @Get('/employees/1')
      one(): Employee {
        return employee({ id: 1, name: 'Ada', salary: 100 });
      }
    }
    const run = (raw: unknown) =>
      compileHandler(EmployeeApi, 'one', {
        container: new Container({ classes: [EmployeeApi] }),
        pipeline: new PipelineSettings(),
      }).invoke(raw);
    testMatch.like(await run({}), { ok: true, body: { id: 1, name: 'Ada' } });
    testMatch.like(await run({ perms: ['salary.read'] }), {
      ok: true,
      body: { salary: 100 },
    });
  });

  test('[4.1.8] a permission of a field rule is decided as for @HasPermission: glo:, this:, @Resource', () => {
    permissionEvaluation.$testUseProject('hr');
    try {
      @Resource('payroll')
      class Payslip {
        @Field('number')
        @DenyView({ permission: ['audit'] })
        @DenyUpdate({ permission: ['this:freeze'] })
        net?: number;
      }
      assert.equal(fieldAccess.canView(Payslip, 'net', { permissions: ['glo:audit'] }), false);
      assert.equal(fieldAccess.canView(Payslip, 'net', { permissions: ['payroll:audit'] }), false);
      assert.equal(fieldAccess.canView(Payslip, 'net', { permissions: ['audit'] }), true);
      const before = Object.assign(new Payslip(), { net: 1 });
      testMatch.same(
        fieldAccess.check(Payslip, before, { net: 2 }, { permissions: ['hr:freeze'] }),
        ['net'],
      );
      testMatch.same(fieldAccess.check(Payslip, before, { net: 2 }, {}), []);
    } finally {
      permissionEvaluation.$testReset();
    }
  });

  test('[4.1.9] an unchanged object is no update, whatever the order of its keys', () => {
    assert.equal(
      fieldAccess.operationOf({ a: 1, b: { c: 2, d: 3 } }, { b: { d: 3, c: 2 }, a: 1 }),
      undefined,
    );
    assert.equal(fieldAccess.operationOf({ a: 1, b: undefined }, { a: 1 }), undefined);
    assert.equal(fieldAccess.operationOf([1, 2], [2, 1]), 'update');
    assert.equal(fieldAccess.operationOf({ a: 1 }, { a: 1, b: 2 }), 'update');
    assert.equal(fieldAccess.operationOf(new Date(5), new Date(5)), undefined);
    assert.equal(fieldAccess.operationOf(new Date(5), new Date(6)), 'update');
    const loop: Record<string, unknown> = { a: 1 };
    loop['self'] = loop;
    assert.equal(fieldAccess.operationOf(loop, { a: 1, self: {} }), 'update');
    const record = { salary: 1, title: { en: 'dev', tr: 'gel' } };
    testMatch.same(
      fieldAccess.check(Employee, record, { title: { tr: 'gel', en: 'dev' } }, {}),
      [],
    );
  });

  test('[4.1.10] a protected field of a nested DTO is checked too, named by its path', () => {
    const shop = { name: 'Kadıköy', desk: { name: 'Ayşe' } };
    testMatch.same(
      fieldAccess.check(Shop, shop, { desk: { name: 'Ayşe', pay: 42_000 } }, shopManager),
      ['desk.pay'],
    );
    testMatch.same(
      fieldAccess.check(Shop, shop, { desk: { name: 'Ayşe', pay: 42_000 } }, headOffice),
      [],
    );
    testMatch.same(fieldAccess.check(Shop, undefined, { ...shop }, shopManager), []);
    assert.throws(
      () => {
        fieldAccess.authorize(Shop, undefined, { desk: { name: 'Can', pay: 1 } }, shopManager);
      },
      (e: unknown) => e instanceof FieldAccessDeniedError,
    );
  });

  test('[4.1.11] a nested value is written whole: a field left out of it is cleared', () => {
    const shop = { name: 'Kadıköy', desk: { name: 'Ayşe', pay: 42_000 } };
    testMatch.same(fieldAccess.check(Shop, shop, { desk: { name: 'Ayşe' } }, shopManager), [
      'desk.pay',
    ]);
    testMatch.same(fieldAccess.check(Shop, shop, { desk: undefined }, shopManager), ['desk.pay']);
    testMatch.same(
      fieldAccess.check(Shop, shop, { desk: { name: 'Can', pay: 42_000 } }, shopManager),
      [],
    );
    // The top level is a patch: a field left out of it does not change.
    testMatch.same(fieldAccess.check(Shop, shop, { name: 'Moda' }, shopManager), []);
  });

  test('[4.1.12] the items of a list are compared by index, the entries of a record by key', () => {
    const shop = {
      name: 'Kadıköy',
      team: [{ name: 'Ayşe', pay: 42_000 }, { name: 'Can' }],
      byCity: { izmir: { name: 'Deniz', pay: 40_000 } },
    };
    testMatch.same(
      fieldAccess.check(
        Shop,
        shop,
        {
          team: [
            { name: 'Ayşe', pay: 42_000 },
            { name: 'Can', pay: 1 },
            { name: 'Ece', pay: 2 },
          ],
        },
        shopManager,
      ),
      ['team.1.pay', 'team.2.pay'],
    );
    testMatch.same(
      fieldAccess.check(Shop, shop, { byCity: { izmir: { name: 'Deniz' } } }, shopManager),
      ['byCity.izmir.pay'],
    );
    testMatch.same(
      fieldAccess.check(
        Shop,
        shop,
        { byCity: { izmir: { name: 'Deniz', pay: 40_000 }, bursa: { name: 'Efe' } } },
        shopManager,
      ),
      [],
    );
  });
});
