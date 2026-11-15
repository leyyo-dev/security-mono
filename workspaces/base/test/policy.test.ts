import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  compileHandler,
  Container,
  logger,
  PERMISSIONS,
  PipelineSettings,
  registry,
  type AnyClass,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  Allow,
  Authenticate,
  Authorize,
  Deny,
  LoadPermissions,
  LoadSubject,
  Policy,
  policy,
  PolicyDeniedError,
  SUBJECT,
  type PolicySubject,
} from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

declare module '@leyyo/security' {
  interface PolicySubject {
    readonly userId: string;
    readonly isAdmin?: boolean;
  }
}

class Order {
  constructor(
    readonly id: number,
    readonly ownerId: string,
    readonly status: 'open' | 'closed' = 'open',
  ) {}
}

class RushOrder extends Order {}

class Invoice {
  constructor(readonly total: number) {}
}

@Policy(Order)
class OrderPolicy {
  @Allow('read', 'update')
  owner(order: Order, subject: PolicySubject): boolean {
    return order.ownerId === subject.userId;
  }

  @Allow('read', 'update', 'delete')
  async admin(_order: Order, subject: PolicySubject): Promise<boolean> {
    await Promise.resolve();
    return subject.isAdmin === true;
  }

  @Deny('update', 'delete')
  closed(order: Order): boolean {
    return order.status === 'closed';
  }
}

@Policy(Invoice)
class InvoicePolicy {
  @Allow('read')
  broken(): unknown {
    return 'yes';
  }
}

const ada: PolicySubject = { userId: 'ada' };
const admin: PolicySubject = { userId: 'root', isAdmin: true };

afterEach(() => {
  logger.$testReset();
});

describe('[3.1] policy engine', () => {
  test('[3.1.1] one matching allow is enough; no matching rule denies', async () => {
    assert.equal(await policy.can('read', new Order(1, 'ada'), ada), true);
    assert.equal(await policy.can('read', new Order(1, 'bob'), ada), false);
    assert.equal(await policy.can('read', new Order(1, 'bob'), admin), true);
    assert.equal(await policy.can('delete', new Order(1, 'ada'), ada), false);
    assert.equal(await policy.can('archive', new Order(1, 'ada'), admin), false);
  });

  test('[3.1.2] a matching deny wins over every allow', async () => {
    const closed = new Order(1, 'ada', 'closed');
    assert.equal(await policy.can('read', closed, ada), true);
    assert.equal(await policy.can('update', closed, ada), false);
    assert.equal(await policy.can('delete', closed, admin), false);
  });

  test('[3.1.3] covers subclasses of the record class and plain objects through for()', async () => {
    assert.equal(await policy.can('update', new RushOrder(2, 'ada'), ada), true);
    assert.equal(policy.policyOf(RushOrder), OrderPolicy);
    const row = { id: 3, ownerId: 'ada', status: 'open' as const };
    assert.equal(await policy.for(Order).can('update', row, ada), true);
    assert.equal(
      await testTool.rejectionCodeOf(() => policy.can('read', row, ada)),
      'leyyo.security.policy.missing',
    );
  });

  test('[3.1.4] authorize throws a 403 of the security group and logs the denial', async () => {
    const lines = logger.$testCapture();
    await policy.authorize('read', new Order(1, 'ada'), ada);
    const error = await testTool.rejectionOf(() =>
      policy.authorize('update', new Order(1, 'bob'), ada),
    );
    assert.ok(error instanceof PolicyDeniedError);
    const denied = error;
    assert.equal(denied.name, 'PolicyDeniedError');
    assert.equal(denied.group, 'security');
    testMatch.like(denied.params, { $status: 403, action: 'update', policy: 'OrderPolicy' });
    assert.equal(lines.length, 1);
    testMatch.like(lines[0], {
      level: 'info',
      message: 'access denied',
      tags: ['security'],
      fields: { action: 'update', policy: 'OrderPolicy' },
    });
  });

  test('[3.1.5] filter keeps the allowed records in their order', async () => {
    const orders = [new Order(1, 'ada'), new Order(2, 'bob'), new Order(3, 'ada')];
    testMatch.same(
      (await policy.filter('read', orders, ada)).map((o) => o.id),
      [1, 3],
    );
  });

  test('[3.1.6] refuses a missing subject, a rule without a boolean and empty rules', async () => {
    assert.equal(
      await testTool.rejectionCodeOf(() => policy.can('read', new Order(1, 'ada'))),
      'leyyo.security.policy.no-subject',
    );
    assert.equal(policy.policyOf(Invoice), InvoicePolicy);
    assert.equal(
      await testTool.rejectionCodeOf(() => policy.can('read', new Invoice(5), ada)),
      'leyyo.security.policy.not-boolean',
    );
    assert.throws(() => Allow(), { message: /@Allow needs at least one action/ });
    assert.throws(() => Authorize(''), { message: /@Authorize needs an action/ });
  });
});

const { Api, Get } = httpFixture('policy-test');

interface Raw {
  readonly userId?: string;
}

registry.get(Authenticate).setCallback((ctx) => (ctx.raw as Raw | undefined)?.userId !== undefined);
registry.get(LoadPermissions).setCallback((ctx) => {
  ctx.set(PERMISSIONS, []);
  return true;
});
registry.get(LoadSubject).setCallback((ctx) => {
  ctx.set(SUBJECT, { userId: (ctx.raw as Raw).userId ?? '' });
  return true;
});

const ORDERS = [new Order(1, 'ada'), new Order(2, 'bob'), new Order(3, 'ada')];

@Api()
@Authenticate()
@LoadSubject()
@LoadPermissions()
class OrderApi {
  @Get('/orders/1')
  @Authorize('read')
  one(): Order | undefined {
    return ORDERS[0];
  }

  @Get('/orders')
  @Authorize('read')
  list(): Order[] {
    return ORDERS;
  }

  @Get('/orders/strict')
  @Authorize('read', { list: 'deny' })
  strict(): Order[] {
    return ORDERS;
  }

  @Get('/rows')
  @Authorize('read', { record: Order })
  rows(): object[] {
    return [{ ownerId: 'ada' }, { ownerId: 'bob' }];
  }
}

interface Page<T> {
  readonly items: T[];
  readonly pagination: { readonly limit: number; readonly offset: number; readonly total: number };
}

@Api()
@Authenticate()
@LoadSubject()
@LoadPermissions()
class PageApi {
  @Get('/orders/page')
  @Authorize('read')
  page(): Page<Order> {
    return { items: ORDERS, pagination: { limit: 10, offset: 0, total: 3 } };
  }

  @Get('/rows/page')
  @Authorize('read', { record: Order })
  rows(): Page<object> {
    return {
      items: [{ ownerId: 'ada' }, { ownerId: 'bob' }],
      pagination: { limit: 10, offset: 0, total: 2 },
    };
  }

  @Get('/orders/page/strict')
  @Authorize('read', { list: 'deny' })
  strict(): Page<Order> {
    return { items: ORDERS, pagination: { limit: 10, offset: 0, total: 3 } };
  }
}

function run(member: string, raw: Raw, cls: AnyClass = OrderApi) {
  return invokeHandler(cls, member, raw);
}

describe('[3.2] @Authorize and @LoadSubject', () => {
  test('[3.2.1] the subject is loaded after authentication and permissions', () => {
    const plan = compileHandler(OrderApi, 'one', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    testMatch.same(
      plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, '')),
      ['Authenticate', 'LoadPermissions', 'LoadSubject', 'Authorize'],
    );
  });

  test('[3.2.2] a record must be allowed', async () => {
    testMatch.like(await run('one', { userId: 'ada' }), { ok: true });
    testMatch.like(await run('one', { userId: 'bob' }), {
      status: 403,
      body: { name: 'leyyo.security.PolicyDeniedError' },
    });
  });

  test('[3.2.3] a list is filtered by default, denied as a whole with list: deny', async () => {
    const listed = await run('list', { userId: 'ada' });
    assert.equal(listed.ok, true);
    testMatch.same(
      (listed.body as Order[]).map((o) => o.id),
      [1, 3],
    );
    testMatch.like(await run('strict', { userId: 'ada' }), { status: 403 });
  });

  test('[3.2.4] plain objects are checked with the record class given', async () => {
    testMatch.like(await run('rows', { userId: 'bob' }), {
      ok: true,
      body: [{ ownerId: 'bob' }],
    });
  });

  test('[3.2.5] a list answer { items, pagination } is filtered by its items; the pagination is kept', async () => {
    const page = await run('page', { userId: 'ada' }, PageApi);
    assert.equal(page.ok, true);
    const body = page.body as Page<Order> | undefined;
    testMatch.same(
      body?.items.map((o) => o.id),
      [1, 3],
    );
    testMatch.same(body?.pagination, { limit: 10, offset: 0, total: 3 });
    testMatch.like(await run('rows', { userId: 'bob' }, PageApi), {
      ok: true,
      body: { items: [{ ownerId: 'bob' }] },
    });
    testMatch.like(await run('strict', { userId: 'ada' }, PageApi), { status: 403 });
  });
});
