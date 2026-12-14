import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  Field,
  fieldGuard,
  GROUPS,
  PERMISSIONS,
  permissionCheck,
  ROLES,
  testResets,
} from '@leyyo/core';
import {
  CanUpdate,
  DenyUpdate,
  DenyView,
  FieldAccessDeniedError,
  fieldAccess,
} from '@leyyo/security';
import { attachSecurity } from './support.ts';

const hadHooks = permissionCheck.hasHook || fieldGuard.hasHook;
attachSecurity();

class Salary {
  @Field('leyyo.core.Integer')
  @CanUpdate({ role: ['hr'] })
  amount!: number;
}

/** A payslip whose bonus is denied to callers the IAM snapshot marks as restricted. */
class Payslip {
  @Field('string')
  name!: string;
  @Field('leyyo.core.Integer')
  @DenyView({ permission: ['payslip.bonus'] })
  @DenyUpdate({ permission: ['payslip.bonus'] })
  bonus!: number;
}

describe('security area', () => {
  test('[security-t58] attaching a security provider fills the hooks of leyyo/core, once', () => {
    assert.equal(hadHooks, false);
    // A provider attached again finds them filled by this package.
    attachSecurity();
    assert.equal(permissionCheck.hasHook, true);
    assert.equal(fieldGuard.hasHook, true);
    assert.notEqual(fieldAccess, undefined);
  });

  test('[security-t191] after the test resets of core, a provider attached again fills the hooks again', async () => {
    await testResets.$testRun();
    assert.equal(permissionCheck.hasHook, false);
    attachSecurity();
    assert.equal(permissionCheck.hasHook, true);
    assert.equal(fieldGuard.hasHook, true);
  });

  test('[security-t59] permissionCheck answers from the permissions of the call', () => {
    asl.run('http', () => {
      asl.set(PERMISSIONS, ['billing.Invoice:confirm', 'glo:export']);
      assert.equal(permissionCheck.has('confirm', 'billing.Invoice'), true);
      assert.equal(permissionCheck.has('confirm', 'billing.Order', { fallback: true }), false);
      assert.equal(permissionCheck.has('export', 'billing.Order'), true);
      assert.equal(permissionCheck.has('export'), true);
    });
  });

  test('[security-t60] outside a call it leaves the answer to the fallback', () => {
    assert.equal(permissionCheck.has('confirm', 'billing.Invoice', { fallback: false }), false);
    assert.equal(permissionCheck.has('confirm', 'billing.Invoice'), true);
  });
});

describe('fieldGuard.authorizeWrite', () => {
  test('[security-t61] a caller without the rule may not update the field; with it, it may', () => {
    asl.run('http', () => {
      assert.throws(() => {
        fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
      }, FieldAccessDeniedError);
      asl.set(ROLES, ['hr']);
      assert.doesNotThrow(() => {
        fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
      });
    });
  });

  test('[security-t62] work of the system is not checked', () => {
    assert.doesNotThrow(() => {
      fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
    });
    asl.run('cron', () => {
      fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
    });
  });
});

describe('fieldGuard.authorizeInput', () => {
  test('[security-t234] a hand-written handler cannot let a caller change a protected field', () => {
    asl.run('http', () => {
      assert.throws(() => {
        fieldGuard.authorizeInput(Salary, { amount: 2 }, 'change');
      }, FieldAccessDeniedError);
      asl.set(ROLES, ['hr']);
      assert.doesNotThrow(() => {
        fieldGuard.authorizeInput(Salary, { amount: 2 }, 'change');
      });
    });
    asl.run('cron', () => {
      fieldGuard.authorizeInput(Salary, { amount: 2 }, 'change');
    });
  });
});

describe('fieldGuard and the tokens of the call', () => {
  test('[security-t206] a deny rule asked through fieldGuard reads every token of the call, not only the grants', () => {
    // A provider whose deny reads the claims (an IAM snapshot would be the same), not PERMISSIONS.
    attachSecurity({
      denyPermission: (action, _resource, scope) =>
        action === 'payslip.bonus' && scope.find(AUTH_CLAIMS)?.['restricted'] === true,
    });
    asl.run('http', () => {
      asl.set(AUTH_SCHEME, 'jwt');
      asl.set(AUTH_CLAIMS, { sub: 'u1', restricted: true });
      asl.set(PERMISSIONS, []);
      asl.set(ROLES, []);
      asl.set(GROUPS, []);
      assert.equal(fieldGuard.viewerOf(Payslip)('bonus'), false, 'hidden from the answer');
      assert.equal(fieldGuard.viewerOf(Payslip)('name'), true);
      assert.throws(() => {
        fieldGuard.authorizeWrite(Payslip, { name: 'p', bonus: 1 }, { name: 'p', bonus: 2 });
      }, FieldAccessDeniedError);
      // The same as the engine asked without a caller, which reads the call itself.
      assert.equal(fieldAccess.viewerOf(Payslip)('bonus'), false);
      // Without the restriction the bonus shows again.
      asl.set(AUTH_CLAIMS, { sub: 'u1' });
      assert.equal(fieldGuard.viewerOf(Payslip)('bonus'), true);
    });
    // Outside a call a caller given alone sees no tokens but its grants.
    assert.equal(fieldAccess.viewerOf(Payslip, { permissions: [] })('bonus'), true);
  });

  test('[security-t243] a caller given for another viewer is judged by its own grants, never by the claims of the running call', () => {
    attachSecurity({
      denyPermission: (action, _resource, scope) =>
        action === 'payslip.bonus' && scope.find(AUTH_CLAIMS)?.['restricted'] === true,
    });
    asl.run('http', () => {
      const own = { permissions: [] as string[], roles: [] as string[], groups: [] as string[] };
      asl.set(AUTH_SCHEME, 'jwt');
      asl.set(AUTH_CLAIMS, { sub: 'u1', restricted: true });
      asl.set(PERMISSIONS, own.permissions);
      asl.set(ROLES, own.roles);
      asl.set(GROUPS, own.groups);
      // The call's own lists: the claims of the call count.
      assert.equal(fieldAccess.viewerOf(Payslip, own)('bonus'), false);
      // Another viewer (a mail to a colleague, an export for an auditor): only its own grants.
      const other = { permissions: [], roles: [], groups: [] };
      assert.equal(fieldAccess.viewerOf(Payslip, other)('bonus'), true);
      assert.doesNotThrow(() => {
        fieldAccess.authorize(Payslip, { name: 'p', bonus: 1 }, { bonus: 2 }, other);
      });
    });
  });
});
