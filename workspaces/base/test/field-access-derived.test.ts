import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { attachSecurity } from './support.ts';

attachSecurity();
import {
  Dto,
  Field,
  Key,
  Fqn,
  IntersectionType,
  OmitType,
  PartialType,
  PickType,
  type AccessCaller,
  type AnyClass,
} from '@leyyo/core';
import {
  Boundary,
  CanUpdate,
  CanView,
  DenyView,
  Facet,
  FieldAccess,
  fieldAccess,
  Owner,
  recordMarking,
  Resource,
} from '@leyyo/security';

@Fqn('com.velo.derived.Employee')
@Resource('employee')
@Dto()
class Employee {
  @Field('string')
  @Owner()
  id!: string;

  @Field('string')
  @Boundary('branch')
  branchId!: string;

  @Field('number')
  @CanView({ permission: ['read-salary'] })
  @CanUpdate({ role: ['hr-admin'] })
  salary!: number;

  @Field('string')
  @DenyView({ permission: ['blind'] })
  note!: string;

  @Field('string')
  @Facet('bonus')
  bonus!: string;
}

@Fqn('com.velo.derived.Badge')
@Dto()
class Badge {
  @Field('string')
  code!: string;
}

const caller = (permissions: string[], roles: string[] = []): AccessCaller => ({
  permissions,
  roles,
  groups: [],
});

const DERIVED: readonly (readonly [string, AnyClass])[] = [
  ['pick', PickType(Employee, ['salary', 'note', 'bonus'])],
  ['omit', OmitType(Employee, ['id'])],
  ['partial', PartialType(Employee)],
  ['subclass', class PatchEmployee extends PartialType(Employee) {}],
  ['intersection', IntersectionType(Badge, Employee)],
];

describe('field rules of derived types', () => {
  test('[security-t379] a field keeps its rules in a type made from its class', () => {
    for (const [name, cls] of DERIVED) {
      assert.equal(fieldAccess.canView(cls, 'salary', caller([])), false, name);
      assert.equal(fieldAccess.canView(cls, 'bonus', caller([])), false, name);
      assert.equal(fieldAccess.canView(cls, 'note', caller([])), true, name);
      const denied = fieldAccess.checkInput(cls, { salary: 5 }, 'change', caller([]));
      assert.deepEqual(denied, ['salary'], name);
    }
  });

  test('[security-t380] its permissions are asked on the resource of the class that wrote them', () => {
    for (const [name, cls] of [['itself', Employee] as const, ...DERIVED]) {
      const reader = caller(['employee:read-salary']);
      assert.equal(fieldAccess.canView(cls, 'salary', reader), true, `${name}: allowed`);
      const blind = caller(['employee:blind']);
      assert.equal(fieldAccess.canView(cls, 'note', blind), false, `${name}: denied`);
    }
  });

  test('[security-t381] the markers of a record come along with their fields', () => {
    const partial = recordMarking.of(PartialType(Employee));
    assert.equal(partial.owner, 'id');
    assert.deepEqual({ ...partial.boundaries }, { branch: 'branchId' });
    assert.equal(recordMarking.of(OmitType(Employee, ['id'])).owner, undefined);
  });

  @Fqn('com.velo.derived.Account')
  @FieldAccess({ default: 'deny' })
  @Dto()
  class Account {
    @Key()
    @Field('string')
    id!: string;

    @Field('string')
    @CanView({ role: ['clerk'] })
    owner!: string;

    // Added later, and its rule forgotten.
    @Field('number')
    creditCents!: number;
  }

  test('[security-t382] a deny default holds in a type made from the class, for the fields of that class', () => {
    class PatchAccount extends PartialType(Account) {
      @Field('string')
      reason?: string;
    }
    const clerk = caller([], ['clerk']);
    for (const cls of [
      Account,
      PickType(Account, ['id', 'owner', 'creditCents']),
      PartialType(PickType(Account, ['id', 'owner', 'creditCents'])),
      PatchAccount,
      IntersectionType(Badge, Account),
    ]) {
      assert.equal(fieldAccess.canView(cls, 'id', clerk), true, `${cls.name}: key`);
      assert.equal(fieldAccess.canView(cls, 'owner', clerk), true, `${cls.name}: rule`);
      assert.equal(fieldAccess.canView(cls, 'creditCents', clerk), false, cls.name);
      assert.equal(fieldAccess.mayHide(cls, 'creditCents'), true, cls.name);
      assert.deepEqual(
        fieldAccess.checkInput(cls, { creditCents: 5 }, 'change', clerk),
        ['creditCents'],
        cls.name,
      );
    }
    // A field of its own is under the default too, as in a subclass.
    assert.equal(fieldAccess.canView(PatchAccount, 'reason', clerk), false);
    // The fields of the other class of an intersection follow their own class.
    const both = IntersectionType(Badge, Account);
    assert.equal(fieldAccess.canView(both, 'code', clerk), true);
    assert.equal(fieldAccess.mayHide(both, 'code'), false);
    assert.deepEqual(fieldAccess.checkInput(both, { code: 'x' }, 'change', clerk), []);
  });

  test('[security-t383] a @FieldAccess of the derived type itself wins', () => {
    @FieldAccess({ default: 'open' })
    class OpenAccount extends PickType(Account, ['creditCents']) {}
    assert.equal(fieldAccess.canView(OpenAccount, 'creditCents', caller([])), true);
    @FieldAccess({ default: 'deny' })
    class ClosedBadge extends PartialType(Badge) {}
    assert.equal(fieldAccess.canView(ClosedBadge, 'code', caller([])), false);
  });
});
