import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  asl,
  Field,
  fieldGuard,
  PERMISSIONS,
  permissionCheck,
  ROLES,
  testResets,
} from '@leyyo/core';
import { CanUpdate, FieldAccessDeniedError, fieldAccess } from '@leyyo/security';
import { attachSecurity } from './support.ts';

const hadHooks = permissionCheck.hasHook || fieldGuard.hasHook;
attachSecurity();

class Salary {
  @Field('leyyo.core.Integer') @CanUpdate({ role: ['hr'] }) amount!: number;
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
