import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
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

describe('stereotypes', () => {
  test('[security-t114] the middleware is check:security or interceptor:security', () => {
    for (const factory of [Authenticate, HasPermission, RequireM2m]) {
      testMatch.like(stereotypes.of(registry.get(factory)), {
        kind: 'check',
        sub: 'security',
      });
    }
    testMatch.like(stereotypes.of(registry.get(Authorize)), {
      kind: 'interceptor',
      sub: 'security',
    });
  });

  test('[security-t115] a @Policy class is a policy, a field access decorator an access', () => {
    class Order {
      readonly id: string = 'o1';
    }
    @Policy(Order)
    class OrderPolicy {
      readonly name: string = 'orders';
    }
    assert.equal(stereotypes.of(OrderPolicy)?.kind, 'policy');
    assert.equal(stereotypes.info('policy').suffix, 'policy');
    assert.equal(stereotypes.of(registry.get(CanView))?.kind, 'access');
    assert.equal(stereotypes.of(registry.get(DenyUpdate))?.kind, 'access');
  });
});
