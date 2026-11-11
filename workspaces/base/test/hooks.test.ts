import { describe, expect, it } from 'vitest';
import { asl, fieldGuard, PERMISSIONS, permissionCheck } from '@leyyo/core';
import { fieldAccess, securityHooks } from '@leyyo/security';

securityHooks.install();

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
