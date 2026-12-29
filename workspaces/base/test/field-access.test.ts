import { describe, onTestFinished, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { attachSecurity } from './support.ts';

// The output pipeline of leyyo/core asks fieldGuard, which the security area fills.
attachSecurity();
import {
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  developerWarnings,
  config,
  Field,
  Fqn,
  Key,
  Output,
  PipelineSettings,
  registry,
  transform,
  type AccessCaller,
  type AnyClass,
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
  FieldAccess,
  fieldAccess,
  FieldAccessDeniedError,
  LoadPermissions,
  permissionEvaluation,
  Resource,
} from '@leyyo/security';

/** The params of the warnings `fieldAccess.warnUnruled` gives for the classes. */
function unruled(...classes: AnyClass[]): Record<string, unknown>[] {
  const warned = vi.spyOn(developerWarnings, 'warn');
  try {
    fieldAccess.warnUnruled(classes);
    return warned.mock.calls.map((c) => ({ ...c[2] }));
  } finally {
    warned.mockRestore();
  }
}

class Employee {
  @Key()
  @Field('leyyo.core.Integer')
  id!: number;
  @Field('string')
  name!: string;

  @Field('number | undefined')
  @CanView({ permission: ['salary.read'], group: ['hr'] })
  @DenyView({ group: ['contractors'] })
  @CanSet({ role: ['hr-admin'] })
  @CanUpdate({ permission: ['salary.write'] })
  @CanClear({ role: ['admin'] })
  salary?: number | undefined;

  @Field('string | undefined')
  @CanUpdate({ role: ['hr-admin'] })
  @CanUpdate({ group: ['hr'] })
  @DenyUpdate({ role: ['intern'] })
  title?: string | undefined;
}

class Team {
  @Field('string')
  name!: string;
  @Field(Employee)
  lead!: Employee;
}

const employee = (values: Partial<Employee>): Employee => Object.assign(new Employee(), values);

/** A mechanic of a Velo shop; the pay is set by the head office only. */
@Fqn('com.velo.shop.Mechanic')
class Mechanic {
  @Field('string')
  name!: string;

  @Field('number')
  @CanSet({ role: ['head-office'] })
  @CanUpdate({ role: ['head-office'] })
  @DenyClear({ role: ['shop-manager'] })
  pay?: number | undefined;
}

/** A Velo shop with its mechanics: one at the desk, a team, and one per city of its region. */
@Fqn('com.velo.shop.Shop')
class Shop {
  @Field('string')
  name!: string;
  @Field('com.velo.shop.Mechanic | undefined')
  desk?: Mechanic | undefined;
  @Field('com.velo.shop.Mechanic[]')
  team: Mechanic[] = [];
  @Field('Record<string, com.velo.shop.Mechanic>')
  byCity: Record<string, Mechanic> = {};
  @Field('Set<com.velo.shop.Mechanic>')
  crew = new Set<Mechanic>();
  @Field('Map<string, com.velo.shop.Mechanic>')
  byRegion = new Map<string, Mechanic>();
}

const headOffice: AccessCaller = { roles: ['head-office'] };
const shopManager: AccessCaller = { roles: ['shop-manager'] };

const hrAdmin: AccessCaller = { roles: ['hr-admin'] };

describe('field rules', () => {
  test('[security-t233] a handler input is judged by its write alone: create sets, change updates or clears', () => {
    // A customer who may write nothing protected: a role only the head office has.
    testMatch.same(
      fieldAccess.checkInput(Mechanic, { name: 'Can', pay: 1 }, 'create', shopManager),
      ['pay'],
    );
    testMatch.same(
      fieldAccess.checkInput(Mechanic, { name: 'Can', pay: 1 }, 'create', headOffice),
      [],
    );
    testMatch.same(fieldAccess.checkInput(Mechanic, { pay: 2 }, 'change', shopManager), ['pay']);
    testMatch.same(fieldAccess.checkInput(Mechanic, { pay: 2 }, 'change', headOffice), []);
    // Clearing is denied to a shop manager, allowed to the others; a field left out is not written.
    testMatch.same(fieldAccess.checkInput(Mechanic, { pay: null }, 'change', shopManager), ['pay']);
    testMatch.same(fieldAccess.checkInput(Mechanic, { pay: null }, 'change', headOffice), []);
    testMatch.same(fieldAccess.checkInput(Mechanic, { name: 'Can' }, 'change', shopManager), []);
    // A field given no value on create is not set; one without a rule stays open.
    testMatch.same(fieldAccess.checkInput(Mechanic, { name: 'Can', pay: null }, 'create', {}), []);
    // Nested DTOs are judged the same way inside.
    testMatch.same(
      fieldAccess.checkInput(Shop, { desk: { name: 'Can', pay: 1 } }, 'change', shopManager),
      ['desk.pay'],
    );
    assert.throws(() => {
      fieldAccess.authorizeInput(Mechanic, { pay: 2 }, 'change', shopManager);
    }, FieldAccessDeniedError);
  });

  test('[security-t41] a change is set, update or clear, never two of them', () => {
    assert.equal(fieldAccess.operationOf(undefined, 5), 'set');
    assert.equal(fieldAccess.operationOf(null, 5), 'set');
    assert.equal(fieldAccess.operationOf(4, 5), 'update');
    assert.equal(fieldAccess.operationOf(4, null), 'clear');
    assert.equal(fieldAccess.operationOf(4, 4), undefined);
    assert.equal(fieldAccess.operationOf(undefined, null), undefined);
    assert.equal(fieldAccess.operationOf({ a: [1] }, { a: [1] }), undefined);
  });

  test('[security-t42] set only once: a caller with set alone cannot update afterwards', () => {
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

  test('[security-t43] stacked allows must all match, a deny wins, absent and unchanged fields pass', () => {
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

  test('[security-t44] authorize throws a 403 of the security group with the field names only', () => {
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

  test('[security-t45] responses leave out the fields the caller may not see, nested ones too; logs keep them', () => {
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

  test('[security-t46] a key takes no field rules, and a rule needs a value', () => {
    const keyed = () => {
      class Keyed {
        @Key()
        @CanView({ role: ['admin'] })
        id!: number;
      }
      // Held at the import, thrown by the start's check (nvl-1016).
      registry.check();
      return registry.decoratorsOf(Keyed);
    };
    assert.equal(testTool.codeOf(keyed), 'leyyo.core.decorator.conflict');
    assert.equal(
      testTool.codeOf(() => CanView({})),
      'leyyo.security.field-access.no-values',
    );
  });

  test('[security-t47] a handler response follows the caller loaded by the security chain', async () => {
    const hostDef = defineHost({ fqn: 'access-test.Api', context: 'http' });
    const Api = hostDef.factory(() => hostDef.decorate());
    const getDef = defineEndpoint<string>({ fqn: 'access-test.Get', context: 'http' });
    const Get = getDef.factory((path: string) => getDef.decorate(path));
    attachSecurity({
      loadPermissions: (ctx) => ({
        permissions: (ctx.raw as { perms?: string[] }).perms ?? [],
        roles: [],
        groups: [],
      }),
    });
    @Api()
    @LoadPermissions()
    class EmployeeApi {
      @Get('/employees/1')
      @Output(Employee)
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

  test('[security-t48] a permission of a field rule is decided as for @HasPermission: glo:, this:, @Resource', () => {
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

  test('[security-t49] an unchanged object is no update, whatever the order of its keys', () => {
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

  test('[security-t50] a protected field of a nested DTO is checked too, named by its path', () => {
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

  test('[security-t51] a nested value is written whole: a field left out of it is cleared', () => {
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

  test('[security-t52] the items of a list are compared by index, the entries of a record by key', () => {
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

  test('[security-t242] a Set or a Map of DTOs is checked like a list or a record, never taken as unchanged', () => {
    const ayse = { name: 'Ayşe', pay: 42_000 };
    const shop = {
      name: 'Kadıköy',
      crew: new Set([ayse]),
      byRegion: new Map([['ege', ayse]]),
    };
    testMatch.same(
      fieldAccess.check(
        Shop,
        shop,
        { crew: new Set([ayse, { name: 'Ece', pay: 2 }]) },
        shopManager,
      ),
      ['crew.1.pay'],
    );
    testMatch.same(
      fieldAccess.check(Shop, shop, { crew: new Set([{ name: 'Ayşe', pay: 1 }]) }, shopManager),
      ['crew.0.pay'],
    );
    testMatch.same(
      fieldAccess.check(
        Shop,
        shop,
        { byRegion: new Map([['ege', { name: 'Ayşe', pay: 1 }]]) },
        shopManager,
      ),
      ['byRegion.ege.pay'],
    );
    testMatch.same(
      fieldAccess.check(
        Shop,
        shop,
        { crew: new Set([ayse]), byRegion: new Map([['ege', ayse]]) },
        shopManager,
      ),
      [],
    );
  });

  /** An invoice whose `creditCents` was added later, without a rule. */
  @FieldAccess({ default: 'deny' })
  class Invoice {
    @Key()
    @Field('leyyo.core.Integer')
    id!: number;
    @Field('number')
    @CanView({ role: ['billing'] })
    @CanSet({ role: ['billing'] })
    @CanUpdate({ role: ['billing'] })
    totalCents!: number;
    @Field('number | undefined')
    creditCents?: number | undefined;
  }

  test('[security-t292] under @FieldAccess({ default: deny }) a field without an allow rule is hidden and refused for everybody; a key stays open', () => {
    const billing: AccessCaller = { roles: ['billing'] };
    const invoice = Object.assign(new Invoice(), { id: 7, totalCents: 900, creditCents: 100 });
    testMatch.same(transform(invoice, 'response', { caller: billing }), { id: 7, totalCents: 900 });
    testMatch.same(transform(invoice, 'response', { caller: {} }), { id: 7 });
    testMatch.same(fieldAccess.check(Invoice, invoice, { creditCents: 50 }, billing), [
      'creditCents',
    ]);
    testMatch.same(fieldAccess.check(Invoice, invoice, { totalCents: 800 }, billing), []);
    testMatch.same(fieldAccess.checkInput(Invoice, { id: 8, creditCents: 1 }, 'create', billing), [
      'creditCents',
    ]);
    assert.ok(fieldAccess.mayHide(Invoice, 'creditCents'));
    assert.ok(!fieldAccess.mayHide(Invoice, 'id'));
    assert.throws(
      () => {
        fieldAccess.authorize(Invoice, invoice, { creditCents: 50 }, billing);
      },
      testMatch.error({ name: FieldAccessDeniedError.name }),
    );
  });

  /** A stand-in of `@Path` of `@leyyo/common-http`: a source tagged `http-source`, `source: 'path'`. */
  const pathSource = registry.define<{ readonly source: string }, 'field' | 'accessor'>({
    fqn: 'test.security.Path',
    targets: ['field', 'accessor'],
    category: 'field',
    tags: ['http-source'],
  });
  const Path = (): ReturnType<typeof pathSource.decorate> =>
    pathSource.decorate({ source: 'path' });
  const Query = (): ReturnType<typeof pathSource.decorate> =>
    pathSource.decorate({ source: 'query' });

  /** `PATCH /customers/:id` under deny: the id comes from the path. */
  @FieldAccess({ default: 'deny' })
  class CustomerPatch {
    @Path()
    @Field('leyyo.core.PlainText')
    id!: string;
    @Query()
    @Field('leyyo.core.PlainText | undefined')
    reason?: string;
    @CanUpdate({ role: ['customer'] })
    @Field('leyyo.core.PlainText | undefined')
    name?: string;
    @Field('leyyo.core.Integer | undefined')
    creditCents?: number;
  }

  test('[security-t384] under the default deny a field read from the path stays open like a key, a field of another source does not; the rest is denied as before', () => {
    const customer: AccessCaller = { roles: ['customer'] };
    testMatch.same(
      fieldAccess.checkInput(CustomerPatch, { id: 'c-1', name: 'Ada' }, 'change', customer),
      [],
    );
    testMatch.same(
      fieldAccess.checkInput(CustomerPatch, { id: 'c-1', creditCents: 5000 }, 'change', customer),
      ['creditCents'],
    );
    testMatch.same(
      fieldAccess.checkInput(CustomerPatch, { id: 'c-1', reason: 'x' }, 'change', customer),
      ['reason'],
    );
    assert.ok(!fieldAccess.mayHide(CustomerPatch, 'id'));
  });

  test('[security-t385] only the default deny steps aside for a path field: a rule that names it and refuses still refuses', () => {
    @FieldAccess({ default: 'deny' })
    class FrozenPatch {
      @Path()
      @DenyUpdate({ role: ['intern'] })
      @Field('leyyo.core.PlainText')
      id!: string;
    }
    testMatch.same(
      fieldAccess.checkInput(FrozenPatch, { id: 'c-1' }, 'change', { roles: ['intern'] }),
      ['id'],
    );
    testMatch.same(
      fieldAccess.checkInput(FrozenPatch, { id: 'c-1' }, 'change', { roles: ['customer'] }),
      [],
    );
  });

  test('[security-t293] SECURITY_FIELD_ACCESS_DEFAULT=deny denies the fields without a rule of every class; @FieldAccess({ default: open }) opens one again', () => {
    @FieldAccess({ default: 'open' })
    class Note {
      @Field('string')
      text!: string;
    }
    const loaded = config.isLoaded;
    onTestFinished(() => {
      config.$testReset();
      if (loaded) {
        config.load({ sources: [testTool.source({})] });
      }
    });
    config.$testReset();
    config.load({ sources: [testTool.source({ SECURITY_FIELD_ACCESS_DEFAULT: 'deny' })] });
    testMatch.same(fieldAccess.checkInput(Employee, { name: 'Ada' }, 'create', hrAdmin), ['name']);
    testMatch.same(transform(employee({ id: 1, name: 'Ada' }), 'response', { caller: hrAdmin }), {
      id: 1,
    });
    testMatch.same(fieldAccess.checkInput(Note, { text: 'hi' }, 'create', {}), []);
  });

  test('[security-t294] the default is open: a field without a rule is seen and written by everybody', () => {
    testMatch.same(fieldAccess.checkInput(Employee, { name: 'Ada' }, 'create', {}), []);
    testMatch.same(transform(employee({ id: 1, name: 'Ada' }), 'response', { caller: {} }), {
      id: 1,
      name: 'Ada',
    });
  });

  test('[security-t389] a guarded class names its fields without a rule at start, once, without its keys, its path fields and those its parent names', () => {
    class Shopper {
      @Key()
      @Field('leyyo.core.Integer')
      shopperId!: number;
      @Path()
      @Field('leyyo.core.PlainText')
      shop!: string;
      @Field('string')
      @CanUpdate({ role: ['admin'] })
      role!: string;
      @Field('number')
      creditCents!: number;
    }
    class Member extends Shopper {
      @Field('string')
      tier!: string;
    }
    class Plain {
      @Field('string')
      text!: string;
    }
    const told = unruled(Shopper, Member, Plain);
    testMatch.same(
      told.map((w) => [w['target'], w['fields']]),
      [
        ['Shopper', ['creditCents']],
        ['Member', ['tier']],
      ],
    );
  });

  test('[security-t390] a class that says its default, deny or open, itself or through its parent, is not asked about; nor any under SECURITY_FIELD_ACCESS_DEFAULT=deny', () => {
    @FieldAccess({ default: 'open' })
    class OpenShopper {
      @Field('string')
      @CanUpdate({ role: ['admin'] })
      role!: string;
      @Field('number')
      creditCents!: number;
    }
    class OpenMember extends OpenShopper {
      @Field('string')
      tier!: string;
    }
    @FieldAccess({ default: 'deny' })
    class ClosedShopper {
      @Field('string')
      @CanUpdate({ role: ['admin'] })
      role!: string;
      @Field('number')
      creditCents!: number;
    }
    testMatch.same(unruled(OpenShopper, OpenMember, ClosedShopper), []);
    const loaded = config.isLoaded;
    onTestFinished(() => {
      config.$testReset();
      if (loaded) {
        config.load({ sources: [testTool.source({})] });
      }
    });
    assert.equal(unruled(Employee).length, 1);
    config.$testReset();
    config.load({ sources: [testTool.source({ SECURITY_FIELD_ACCESS_DEFAULT: 'deny' })] });
    testMatch.same(unruled(Employee), []);
  });
});
