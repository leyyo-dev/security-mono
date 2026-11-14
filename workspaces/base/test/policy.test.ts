import { afterEach, describe, expect, it } from 'vitest';
import {
  compileHandler,
  Container,
  DeveloperError,
  logger,
  PERMISSIONS,
  PipelineSettings,
  registry,
  type AnyClass,
} from '@leyyo/core';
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

/** The error thrown by `fn`; a test without one fails here. */
async function thrown(fn: () => Promise<unknown>): Promise<unknown> {
  try {
    await fn();
  } catch (e) {
    return e;
  }
  throw new DeveloperError('test.no-error', 'nothing was thrown');
}

afterEach(() => {
  logger.$testReset();
});

describe('[3.1] policy engine', () => {
  it('[3.1.1] one matching allow is enough; no matching rule denies', async () => {
    expect(await policy.can('read', new Order(1, 'ada'), ada)).toBe(true);
    expect(await policy.can('read', new Order(1, 'bob'), ada)).toBe(false);
    expect(await policy.can('read', new Order(1, 'bob'), admin)).toBe(true);
    expect(await policy.can('delete', new Order(1, 'ada'), ada)).toBe(false);
    expect(await policy.can('archive', new Order(1, 'ada'), admin)).toBe(false);
  });

  it('[3.1.2] a matching deny wins over every allow', async () => {
    const closed = new Order(1, 'ada', 'closed');
    expect(await policy.can('read', closed, ada)).toBe(true);
    expect(await policy.can('update', closed, ada)).toBe(false);
    expect(await policy.can('delete', closed, admin)).toBe(false);
  });

  it('[3.1.3] covers subclasses of the record class and plain objects through for()', async () => {
    expect(await policy.can('update', new RushOrder(2, 'ada'), ada)).toBe(true);
    expect(policy.policyOf(RushOrder)).toBe(OrderPolicy);
    const row = { id: 3, ownerId: 'ada', status: 'open' as const };
    expect(await policy.for(Order).can('update', row, ada)).toBe(true);
    const error = await thrown(() => policy.can('read', row, ada));
    expect((error as DeveloperError).code).toBe('leyyo.security.policy.missing');
  });

  it('[3.1.4] authorize throws a 403 of the security group and logs the denial', async () => {
    const lines = logger.$testCapture();
    await policy.authorize('read', new Order(1, 'ada'), ada);
    const error = await thrown(() => policy.authorize('update', new Order(1, 'bob'), ada));
    expect(error).toBeInstanceOf(PolicyDeniedError);
    const denied = error as PolicyDeniedError;
    expect(denied.name).toBe('PolicyDeniedError');
    expect(denied.group).toBe('security');
    expect(denied.params).toMatchObject({ $status: 403, action: 'update', policy: 'OrderPolicy' });
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({
      level: 'info',
      message: 'access denied',
      tags: ['security'],
      fields: { action: 'update', policy: 'OrderPolicy' },
    });
  });

  it('[3.1.5] filter keeps the allowed records in their order', async () => {
    const orders = [new Order(1, 'ada'), new Order(2, 'bob'), new Order(3, 'ada')];
    expect((await policy.filter('read', orders, ada)).map((o) => o.id)).toEqual([1, 3]);
  });

  it('[3.1.6] refuses a missing subject, a rule without a boolean and empty rules', async () => {
    const noSubject = await thrown(() => policy.can('read', new Order(1, 'ada')));
    expect((noSubject as DeveloperError).code).toBe('leyyo.security.policy.no-subject');
    expect(policy.policyOf(Invoice)).toBe(InvoicePolicy);
    const notBoolean = await thrown(() => policy.can('read', new Invoice(5), ada));
    expect((notBoolean as DeveloperError).code).toBe('leyyo.security.policy.not-boolean');
    expect(() => Allow()).toThrow('@Allow needs at least one action');
    expect(() => Authorize('')).toThrow('@Authorize needs an action');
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
  it('[3.2.1] the subject is loaded after authentication and permissions', () => {
    const plan = compileHandler(OrderApi, 'one', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    expect(plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, ''))).toEqual([
      'Authenticate',
      'LoadPermissions',
      'LoadSubject',
      'Authorize',
    ]);
  });

  it('[3.2.2] a record must be allowed', async () => {
    expect(await run('one', { userId: 'ada' })).toMatchObject({ ok: true });
    expect(await run('one', { userId: 'bob' })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.PolicyDeniedError' },
    });
  });

  it('[3.2.3] a list is filtered by default, denied as a whole with list: deny', async () => {
    const listed = await run('list', { userId: 'ada' });
    expect(listed.ok).toBe(true);
    expect((listed.ok ? (listed.body as Order[]) : []).map((o) => o.id)).toEqual([1, 3]);
    expect(await run('strict', { userId: 'ada' })).toMatchObject({ status: 403 });
  });

  it('[3.2.4] plain objects are checked with the record class given', async () => {
    expect(await run('rows', { userId: 'bob' })).toMatchObject({
      ok: true,
      body: [{ ownerId: 'bob' }],
    });
  });

  it('[3.2.5] a list answer { items, pagination } is filtered by its items; the pagination is kept', async () => {
    const page = await run('page', { userId: 'ada' }, PageApi);
    expect(page.ok).toBe(true);
    const body = (page.ok ? page.body : undefined) as Page<Order> | undefined;
    expect(body?.items.map((o) => o.id)).toEqual([1, 3]);
    expect(body?.pagination).toEqual({ limit: 10, offset: 0, total: 3 });
    expect(await run('rows', { userId: 'bob' }, PageApi)).toMatchObject({
      ok: true,
      body: { items: [{ ownerId: 'bob' }] },
    });
    expect(await run('strict', { userId: 'ada' }, PageApi)).toMatchObject({ status: 403 });
  });
});
