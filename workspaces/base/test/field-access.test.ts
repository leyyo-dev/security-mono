import { describe, expect, it } from 'vitest';
import { securityHooks } from '@leyyo/security';

// The output pipeline of leyyo/core asks fieldGuard, which this package fills.
securityHooks.install();
import {
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  DeveloperError,
  Field,
  GROUPS,
  Key,
  PERMISSIONS,
  PipelineSettings,
  registry,
  ROLES,
  transform,
  type AccessCaller,
} from '@leyyo/core';
import {
  CanClear,
  CanSet,
  CanUpdate,
  CanView,
  DenyUpdate,
  DenyView,
  fieldAccess,
  FieldAccessDeniedError,
  LoadPermissions,
  permissionEvaluation,
  Resource,
} from '@leyyo/security';

class Employee {
  @Key() @Field('integer') id!: number;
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

/** The error `fn` throws; a test without one fails here. */
function thrown(fn: () => unknown): unknown {
  try {
    fn();
  } catch (e) {
    return e;
  }
  throw new DeveloperError('test.no-error', 'nothing was thrown');
}

const hrAdmin: AccessCaller = { roles: ['hr-admin'] };

describe('[4.1] field rules', () => {
  it('[4.1.1] a change is set, update or clear, never two of them', () => {
    expect(fieldAccess.operationOf(undefined, 5)).toBe('set');
    expect(fieldAccess.operationOf(null, 5)).toBe('set');
    expect(fieldAccess.operationOf(4, 5)).toBe('update');
    expect(fieldAccess.operationOf(4, null)).toBe('clear');
    expect(fieldAccess.operationOf(4, 4)).toBeUndefined();
    expect(fieldAccess.operationOf(undefined, null)).toBeUndefined();
    expect(fieldAccess.operationOf({ a: [1] }, { a: [1] })).toBeUndefined();
  });

  it('[4.1.2] set only once: a caller with set alone cannot update afterwards', () => {
    expect(fieldAccess.check(Employee, undefined, { salary: 100 }, hrAdmin)).toEqual([]);
    expect(
      fieldAccess.check(Employee, employee({ salary: 100 }), { salary: 120 }, hrAdmin),
    ).toEqual(['salary']);
    const writer: AccessCaller = { permissions: ['salary.write'] };
    expect(fieldAccess.check(Employee, employee({ salary: 100 }), { salary: 120 }, writer)).toEqual(
      [],
    );
    // An update right is not a set right.
    expect(fieldAccess.check(Employee, employee({}), { salary: 120 }, writer)).toEqual(['salary']);
    expect(
      fieldAccess.check(Employee, employee({ salary: 100 }), { salary: null }, writer),
    ).toEqual(['salary']);
    expect(
      fieldAccess.check(
        Employee,
        employee({ salary: 100 }),
        { salary: null },
        { roles: ['admin'] },
      ),
    ).toEqual([]);
  });

  it('[4.1.3] stacked allows must all match, a deny wins, absent and unchanged fields pass', () => {
    const before = employee({ title: 'dev', salary: 1 });
    expect(fieldAccess.check(Employee, before, { title: 'lead' }, hrAdmin)).toEqual(['title']);
    const hrAdminInHr: AccessCaller = { roles: ['hr-admin'], groups: ['hr'] };
    expect(fieldAccess.check(Employee, before, { title: 'lead' }, hrAdminInHr)).toEqual([]);
    expect(
      fieldAccess.check(
        Employee,
        before,
        { title: 'lead' },
        { ...hrAdminInHr, roles: ['hr-admin', 'intern'] },
      ),
    ).toEqual(['title']);
    expect(fieldAccess.check(Employee, before, { name: 'Ada', salary: 1 }, {})).toEqual([]);
  });

  it('[4.1.4] authorize throws a 403 of the security group with the field names only', () => {
    const error = thrown(() => {
      fieldAccess.authorize(Employee, employee({ salary: 100 }), { salary: 999 }, {});
    });
    expect(error).toBeInstanceOf(FieldAccessDeniedError);
    const denied = error as FieldAccessDeniedError;
    expect(denied.group).toBe('security');
    expect(denied.params).toEqual({
      $status: 403,
      fields: ['salary'],
    });
  });

  it('[4.1.5] responses leave out the fields the caller may not see, nested ones too; logs keep them', () => {
    const team = Object.assign(new Team(), {
      name: 'core',
      lead: employee({ id: 1, name: 'Ada', salary: 100 }),
    });
    const lead = (out: unknown) => (out as { lead: Record<string, unknown> }).lead;
    expect(lead(transform(team, 'response', { caller: {} }))).toEqual({ id: 1, name: 'Ada' });
    expect(lead(transform(team, 'response', { caller: { groups: ['hr'] } }))).toEqual({
      id: 1,
      name: 'Ada',
      salary: 100,
    });
    expect(
      lead(transform(team, 'response', { caller: { groups: ['hr', 'contractors'] } })),
    ).not.toHaveProperty('salary');
    expect(lead(transform(team, 'log'))).toHaveProperty('salary', 100);
    expect(fieldAccess.canView(Employee, 'salary', { permissions: ['salary.read'] })).toBe(true);
  });

  it('[4.1.6] a key takes no field rules, and a rule needs a value', () => {
    const keyed = () => {
      class Keyed {
        @Key() @CanView({ role: ['admin'] }) id!: number;
      }
      return registry.decoratorsOf(Keyed);
    };
    expect((thrown(keyed) as DeveloperError).code).toBe('leyyo.core.decorator.conflict');
    expect((thrown(() => CanView({})) as DeveloperError).code).toBe(
      'leyyo.security.field-access.no-values',
    );
  });

  it('[4.1.7] a handler response follows the caller loaded by the security chain', async () => {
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
    expect(await run({})).toMatchObject({ ok: true, body: { id: 1, name: 'Ada' } });
    expect(await run({ perms: ['salary.read'] })).toMatchObject({
      ok: true,
      body: { salary: 100 },
    });
  });

  it('[4.1.8] a permission of a field rule is decided as for @HasPermission: glo:, this:, @Resource', () => {
    permissionEvaluation.$testUseProject('hr');
    try {
      @Resource('payroll')
      class Payslip {
        @Field('number')
        @DenyView({ permission: ['audit'] })
        @DenyUpdate({ permission: ['this:freeze'] })
        net?: number;
      }
      expect(fieldAccess.canView(Payslip, 'net', { permissions: ['glo:audit'] })).toBe(false);
      expect(fieldAccess.canView(Payslip, 'net', { permissions: ['payroll:audit'] })).toBe(false);
      expect(fieldAccess.canView(Payslip, 'net', { permissions: ['audit'] })).toBe(true);
      const before = Object.assign(new Payslip(), { net: 1 });
      expect(
        fieldAccess.check(Payslip, before, { net: 2 }, { permissions: ['hr:freeze'] }),
      ).toEqual(['net']);
      expect(fieldAccess.check(Payslip, before, { net: 2 }, {})).toEqual([]);
    } finally {
      permissionEvaluation.$testReset();
    }
  });

  it('[4.1.9] an unchanged object is no update, whatever the order of its keys', () => {
    expect(fieldAccess.operationOf({ a: 1, b: { c: 2, d: 3 } }, { b: { d: 3, c: 2 }, a: 1 })).toBe(
      undefined,
    );
    expect(fieldAccess.operationOf({ a: 1, b: undefined }, { a: 1 })).toBeUndefined();
    expect(fieldAccess.operationOf([1, 2], [2, 1])).toBe('update');
    expect(fieldAccess.operationOf({ a: 1 }, { a: 1, b: 2 })).toBe('update');
    expect(fieldAccess.operationOf(new Date(5), new Date(5))).toBeUndefined();
    expect(fieldAccess.operationOf(new Date(5), new Date(6))).toBe('update');
    const loop: Record<string, unknown> = { a: 1 };
    loop['self'] = loop;
    expect(fieldAccess.operationOf(loop, { a: 1, self: {} })).toBe('update');
    const record = { salary: 1, title: { en: 'dev', tr: 'gel' } };
    expect(fieldAccess.check(Employee, record, { title: { tr: 'gel', en: 'dev' } }, {})).toEqual(
      [],
    );
  });
});
