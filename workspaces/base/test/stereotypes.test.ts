import { describe, expect, it } from 'vitest';
import { registry, stereotypes } from '@leyyo/core';
import {
  Authenticate,
  Authorize,
  CanView,
  DenyUpdate,
  HasPermission,
  Policy,
  RequireM2m,
} from '@leyyo/security';

describe('[15.1] stereotypes', () => {
  it('[15.1.1] the middleware is check:security or interceptor:security', () => {
    for (const factory of [Authenticate, HasPermission, RequireM2m]) {
      expect(stereotypes.of(registry.get(factory))).toMatchObject({
        kind: 'check',
        sub: 'security',
      });
    }
    expect(stereotypes.of(registry.get(Authorize))).toMatchObject({
      kind: 'interceptor',
      sub: 'security',
    });
  });

  it('[15.1.2] a @Policy class is a policy, a field access decorator an access', () => {
    class Order {
      readonly id: string = 'o1';
    }
    @Policy(Order)
    class OrderPolicy {
      readonly name: string = 'orders';
    }
    expect(stereotypes.of(OrderPolicy)?.kind).toBe('policy');
    expect(stereotypes.info('policy').suffix).toBe('policy');
    expect(stereotypes.of(registry.get(CanView))?.kind).toBe('access');
    expect(stereotypes.of(registry.get(DenyUpdate))?.kind).toBe('access');
  });
});
