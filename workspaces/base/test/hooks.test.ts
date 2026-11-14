import { describe, expect, it } from 'vitest';
import { asl, Field, fieldGuard, PERMISSIONS, permissionCheck, ROLES } from '@leyyo/core';
import { CanUpdate, FieldAccessDeniedError, fieldAccess, securityHooks } from '@leyyo/security';

securityHooks.install();

class Salary {
  @Field('integer') @CanUpdate({ role: ['hr'] }) amount!: number;
}

describe('[6.1] securityHooks', () => {
  it('[6.1.1] fills the hooks of leyyo/core', () => {
    expect(securityHooks.isInstalled).toBe(true);
    expect(permissionCheck.hasHook).toBe(true);
    expect(fieldGuard.hasHook).toBe(true);
    expect(fieldAccess).toBeDefined();
  });

  it('[6.1.2] permissionCheck answers from the permissions of the call', () => {
    asl.run('http', () => {
      asl.set(PERMISSIONS, ['billing.Invoice:confirm', 'glo:export']);
      expect(permissionCheck.has('confirm', 'billing.Invoice')).toBe(true);
      expect(permissionCheck.has('confirm', 'billing.Order', { fallback: true })).toBe(false);
      expect(permissionCheck.has('export', 'billing.Order')).toBe(true);
      expect(permissionCheck.has('export')).toBe(true);
    });
  });

  it('[6.1.3] outside a call it leaves the answer to the fallback', () => {
    expect(permissionCheck.has('confirm', 'billing.Invoice', { fallback: false })).toBe(false);
    expect(permissionCheck.has('confirm', 'billing.Invoice')).toBe(true);
  });
});

describe('[6.2] fieldGuard.authorizeWrite', () => {
  it('[6.2.1] a caller without the rule may not update the field; with it, it may', () => {
    asl.run('http', () => {
      expect(() => {
        fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
      }).toThrow(FieldAccessDeniedError);
      asl.set(ROLES, ['hr']);
      expect(() => {
        fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
      }).not.toThrow();
    });
  });

  it('[6.2.2] work of the system is not checked', () => {
    expect(() => {
      fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
    }).not.toThrow();
    asl.run('cron', () => {
      fieldGuard.authorizeWrite(Salary, { amount: 1 }, { amount: 2 });
    });
  });
});
