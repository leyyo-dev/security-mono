import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { asl, Field, fieldGuard, PERMISSIONS, permissionCheck, ROLES } from '@leyyo/core';
import { CanUpdate, FieldAccessDeniedError, fieldAccess, securityHooks } from '@leyyo/security';

securityHooks.install();

class Salary {
  @Field('leyyo.core.Integer') @CanUpdate({ role: ['hr'] }) amount!: number;
}

describe('[6.1] securityHooks', () => {
  test('[6.1.1] fills the hooks of leyyo/core', () => {
    assert.equal(securityHooks.isInstalled, true);
    assert.equal(permissionCheck.hasHook, true);
    assert.equal(fieldGuard.hasHook, true);
    assert.notEqual(fieldAccess, undefined);
  });

  test('[6.1.2] permissionCheck answers from the permissions of the call', () => {
    asl.run('http', () => {
      asl.set(PERMISSIONS, ['billing.Invoice:confirm', 'glo:export']);
      assert.equal(permissionCheck.has('confirm', 'billing.Invoice'), true);
      assert.equal(permissionCheck.has('confirm', 'billing.Order', { fallback: true }), false);
      assert.equal(permissionCheck.has('export', 'billing.Order'), true);
      assert.equal(permissionCheck.has('export'), true);
    });
  });

  test('[6.1.3] outside a call it leaves the answer to the fallback', () => {
    assert.equal(permissionCheck.has('confirm', 'billing.Invoice', { fallback: false }), false);
    assert.equal(permissionCheck.has('confirm', 'billing.Invoice'), true);
  });
});

describe('[6.2] fieldGuard.authorizeWrite', () => {
  test('[6.2.1] a caller without the rule may not update the field; with it, it may', () => {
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

  test('[6.2.2] work of the system is not checked', () => {
    assert.doesNotThrow(() => {
      fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
    });
    asl.run('cron', () => {
      fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
    });
  });
});
