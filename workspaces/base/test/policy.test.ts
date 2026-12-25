import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  Field,
  logger,
  Output,
  PipelineSettings,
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
  type PolicySubject,
} from '@leyyo/security';
import { httpFixture, invokeHandler, attachSecurity } from './support.ts';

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

describe('policy engine', () => {
  test('[security-t72] one matching allow is enough; no matching rule denies', async () => {
    assert.equal(await policy.can('read', new Order(1, 'ada'), ada), true);
    assert.equal(await policy.can('read', new Order(1, 'bob'), ada), false);
    assert.equal(await policy.can('read', new Order(1, 'bob'), admin), true);
    assert.equal(await policy.can('delete', new Order(1, 'ada'), ada), false);
    assert.equal(await policy.can('archive', new Order(1, 'ada'), admin), false);
  });

  test('[security-t73] a matching deny wins over every allow', async () => {
    const closed = new Order(1, 'ada', 'closed');
    assert.equal(await policy.can('read', closed, ada), true);
    assert.equal(await policy.can('update', closed, ada), false);
    assert.equal(await policy.can('delete', closed, admin), false);
  });

  test('[security-t74] covers subclasses of the record class and plain objects through for()', async () => {
    assert.equal(await policy.can('update', new RushOrder(2, 'ada'), ada), true);
    assert.equal(policy.policyOf(RushOrder), OrderPolicy);
    const row = { id: 3, ownerId: 'ada', status: 'open' as const };
    assert.equal(await policy.for(Order).can('update', row, ada), true);
    assert.equal(
      await testTool.rejectionCodeOf(() => policy.can('read', row, ada)),
      'leyyo.security.policy.missing',
    );
  });

  test('[security-t239] a record with an own constructor key is judged by its class, also in a filtered list', async () => {
    const row = Object.assign(new Order(1, 'ada'), { constructor: 'from-the-store' });
    assert.equal(await policy.can('read', row, ada), true);
    assert.equal(await policy.can('read', row, { userId: 'bob' }), false);
    const kept = await policy.filter('read', [row, new Order(2, 'ada'), new Order(3, 'bob')], ada);
    assert.deepEqual(
      kept.map((o) => o.id),
      [1, 2],
    );
  });

  test('[security-t75] authorize throws a 403 of the security group and logs the denial', async () => {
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

  test('[security-t76] filter keeps the allowed records in their order', async () => {
    const orders = [new Order(1, 'ada'), new Order(2, 'bob'), new Order(3, 'ada')];
    testMatch.same(
      (await policy.filter('read', orders, ada)).map((o) => o.id),
      [1, 3],
    );
  });

  test('[security-t77] refuses a missing subject, a rule without a boolean and empty rules', async () => {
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

const { Api, Get, Post } = httpFixture('policy-test');

interface Raw {
  readonly userId?: string;
}

attachSecurity({
  authenticate: (ctx) => (ctx.raw as Raw | undefined)?.userId !== undefined,
  loadPermissions: () => ({ permissions: [] }),
  loadSubject: (ctx) => ({ userId: (ctx.raw as Raw).userId ?? '' }),
});

const ORDERS = [new Order(1, 'ada'), new Order(2, 'bob'), new Order(3, 'ada')];

@Api()
@Authenticate()
@LoadSubject()
@LoadPermissions()
class OrderApi {
  @Get('/orders/1')
  @Authorize('read')
  @Output('object | undefined')
  one(): Order | undefined {
    return ORDERS[0];
  }

  @Get('/orders')
  @Authorize('read')
  @Output('object[]')
  list(): Order[] {
    return ORDERS;
  }

  @Get('/orders/strict')
  @Authorize('read', { list: 'deny' })
  @Output('object[]')
  strict(): Order[] {
    return ORDERS;
  }

  @Get('/rows')
  @Authorize('read', { record: Order })
  @Output('object[]')
  rows(): object[] {
    return [{ ownerId: 'ada' }, { ownerId: 'bob' }];
  }
}

interface Page<T> {
  readonly items: T[];
  readonly pagination: {
    readonly limit: number;
    readonly offset: number;
    readonly total?: number;
    readonly more?: boolean;
  };
}

@Api()
@Authenticate()
@LoadSubject()
@LoadPermissions()
class PageApi {
  @Get('/orders/page')
  @Authorize('read')
  @Output('object')
  page(): Page<Order> {
    return { items: ORDERS, pagination: { limit: 10, offset: 0, total: 3 } };
  }

  @Get('/rows/page')
  @Authorize('read', { record: Order })
  @Output('object')
  rows(): Page<object> {
    return {
      items: [{ ownerId: 'ada' }, { ownerId: 'bob' }],
      pagination: { limit: 10, offset: 0, total: 2 },
    };
  }

  @Get('/orders/page/strict')
  @Authorize('read', { list: 'deny' })
  @Output('object')
  strict(): Page<Order> {
    return { items: ORDERS, pagination: { limit: 10, offset: 0, total: 3 } };
  }

  @Get('/orders/page/first')
  @Authorize('read')
  @Output('object')
  first(): Page<Order> {
    return { items: ORDERS.slice(0, 2), pagination: { limit: 2, offset: 0, total: 3 } };
  }

  @Get('/orders/page/more')
  @Authorize('read')
  @Output('object')
  more(): Page<Order> {
    return { items: ORDERS.slice(2), pagination: { limit: 1, offset: 2, more: true } };
  }

  @Get('/orders/page/own')
  @Authorize('read', { list: 'deny' })
  @Output('object')
  own(): Page<Order> {
    return { items: ORDERS.slice(0, 1), pagination: { limit: 1, offset: 0, total: 3 } };
  }
}

function run(member: string, raw: Raw, cls: AnyClass = OrderApi) {
  return invokeHandler(cls, member, raw);
}

describe('@Authorize and @LoadSubject', () => {
  test('[security-t78] the subject is loaded after authentication and permissions', () => {
    const plan = compileHandler(OrderApi, 'one', {
      container: new Container({ classes: [OrderApi] }),
      pipeline: new PipelineSettings(),
    });
    testMatch.same(
      plan.middleware.map((m) => m.def.fqn.replace(/^leyyo\.(core|security)\./, '')),
      ['Authenticate', 'LoadPermissions', 'LoadSubject', 'Authorize'],
    );
  });

  test('[security-t79] a record must be allowed', async () => {
    testMatch.like(await run('one', { userId: 'ada' }), { ok: true });
    testMatch.like(await run('one', { userId: 'bob' }), {
      status: 403,
      body: { name: 'leyyo.security.PolicyDeniedError' },
    });
  });

  test('[security-t80] a list is filtered by default, denied as a whole with list: deny', async () => {
    const listed = await run('list', { userId: 'ada' });
    assert.equal(listed.ok, true);
    testMatch.same(
      (listed.body as Order[]).map((o) => o.id),
      [1, 3],
    );
    testMatch.like(await run('strict', { userId: 'ada' }), { status: 403 });
  });

  test('[security-t81] plain objects are checked with the record class given', async () => {
    testMatch.like(await run('rows', { userId: 'bob' }), {
      ok: true,
      body: [{ ownerId: 'bob' }],
    });
  });

  test('[security-t82] a list answer { items, pagination } is filtered by its items; it says more, not total', async () => {
    const page = await run('page', { userId: 'ada' }, PageApi);
    assert.equal(page.ok, true);
    const body = page.body as Page<Order> | undefined;
    testMatch.same(
      body?.items.map((o) => o.id),
      [1, 3],
    );
    testMatch.same(body?.pagination, { limit: 10, offset: 0, more: false });
    testMatch.like(await run('rows', { userId: 'bob' }, PageApi), {
      ok: true,
      body: { items: [{ ownerId: 'bob' }] },
    });
    testMatch.like(await run('strict', { userId: 'ada' }, PageApi), { status: 403 });
  });

  test('[security-t83] total never reaches the caller: more is read from it, or kept as the handler gave it', async () => {
    const first = await run('first', { userId: 'bob' }, PageApi);
    testMatch.same(first.body, {
      items: [ORDERS[1]],
      pagination: { limit: 2, offset: 0, more: true },
    });
    const more = await run('more', { userId: 'bob' }, PageApi);
    testMatch.same(more.body, { items: [], pagination: { limit: 1, offset: 2, more: true } });
    const own = await run('own', { userId: 'ada' }, PageApi);
    testMatch.same(own.body, {
      items: [ORDERS[0]],
      pagination: { limit: 1, offset: 0, more: true },
    });
  });
});

const operationDef = defineEndpoint<{ readonly kind: string }>({
  fqn: 'policy-test.Operation',
  context: 'graphql',
});
const Operation = operationDef.factory((kind: string) => operationDef.decorate({ kind }));
const resolverDef = defineHost({ fqn: 'policy-test.Resolver', context: 'graphql' });
const Resolver = resolverDef.factory(() => resolverDef.decorate());
const messageDef = defineEndpoint<string>({ fqn: 'policy-test.OnMessage', context: 'ws' });
const OnMessage = messageDef.factory((type: string) => messageDef.decorate(type));
const socketDef = defineHost({ fqn: 'policy-test.Socket', context: 'ws' });
const Socket = socketDef.factory(() => socketDef.decorate());

@Resolver()
@LoadSubject()
class OrderResolver {
  @Operation('query')
  @Authorize('read')
  order(): Order | undefined {
    return ORDERS[0];
  }

  @Operation('field')
  @Authorize('read')
  parent(): Order | undefined {
    return ORDERS[1];
  }

  @Operation('subscription')
  @Authorize('read')
  changes(): Order[] {
    return ORDERS;
  }
}

@Resolver()
@LoadSubject()
class OrderMutationResolver {
  @Operation('mutation')
  @Authorize('update')
  close(): Order | undefined {
    return ORDERS[0];
  }
}

@Api()
@LoadSubject()
class OrderWriteApi {
  @Post('/orders')
  @Authorize('update')
  create(): Order | undefined {
    return ORDERS[0];
  }
}

@Socket()
@LoadSubject()
class OrderSocket {
  @OnMessage('orders.read')
  @Authorize('read')
  read(): Order | undefined {
    return ORDERS[0];
  }
}

function verifyError(...classes: AnyClass[]): unknown {
  return testTool.errorOf(() => {
    policy.verify(new Container({ classes }));
  });
}

describe('@Authorize only on routes that read', () => {
  test('[security-t84] HTTP GET routes and GraphQL queries, fields and subscriptions pass the start', () => {
    assert.doesNotThrow(() => {
      policy.verify(new Container({ classes: [OrderApi, PageApi, OrderResolver] }));
    });
  });

  test('[security-t85] an HTTP route that writes fails the start, pointing to @AuthorizeRecord', () => {
    testMatch.like(verifyError(OrderApi, OrderWriteApi), {
      code: 'leyyo.security.policy.authorize-write',
      params: {
        where: 'OrderWriteApi.create',
        endpoint: 'policy-test.Route',
        fix: testMatch.text('@AuthorizeRecord'),
      },
    });
  });

  test('[security-t86] a GraphQL mutation fails the start', () => {
    testMatch.like(verifyError(OrderResolver, OrderMutationResolver), {
      code: 'leyyo.security.policy.authorize-write',
      params: { where: 'OrderMutationResolver.close' },
    });
  });

  test('[security-t87] an endpoint that says nothing about writing counts as a write', () => {
    testMatch.like(verifyError(OrderSocket), {
      code: 'leyyo.security.policy.authorize-write',
      params: { where: 'OrderSocket.read' },
    });
  });

  test('[security-t88] the start of the application runs the check', async () => {
    const error = await testTool.rejectionOf(testTool.lifecycle([OrderWriteApi]).start());
    testMatch.like(error, { code: 'leyyo.security.policy.authorize-write' });
  });
});

class Parcel {
  @Field('string')
  id!: string;
  @Field('string')
  state!: string;
  @Field('string[] | undefined')
  labels?: string[] | undefined;
}

@Policy(Parcel)
class ParcelPolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }

  @Deny('read')
  hidden(parcel: Parcel): boolean {
    return parcel.state === 'hidden';
  }
}

const PARCELS = [
  { id: 'seen', state: 'open' },
  { id: 'hidden', state: 'hidden' },
];

@Api()
@Authenticate()
@LoadSubject()
class ParcelApi {
  @Get('/parcels/counted')
  @Authorize('read', { record: Parcel })
  @Output('object')
  counted(): object {
    return { items: PARCELS, total: 2 };
  }

  @Get('/parcels/data')
  @Authorize('read', { record: Parcel })
  @Output('object')
  data(): object {
    return { data: PARCELS };
  }

  @Get('/parcels/unpaged')
  @Authorize('read', { record: Parcel })
  @Output('object')
  unpaged(): object {
    return { items: PARCELS, pagination: null };
  }

  @Get('/parcels/nested')
  @Authorize('read', { record: Parcel })
  @Output('object')
  nested(): object {
    return { result: { items: PARCELS } };
  }

  @Get('/parcels/one')
  @Authorize('read', { record: Parcel })
  @Output('object')
  one(): object {
    return { id: 'seen', state: 'open', labels: ['a'], etag: 7 };
  }
}

describe('@Authorize and an answer that is no record', () => {
  test('[security-t299] a wrapper other than { items, pagination } is refused: its records were not checked', async () => {
    // Using the class keeps its registration: nothing else names a policy.
    assert.equal(ParcelPolicy.name, 'ParcelPolicy');
    for (const member of ['counted', 'data', 'unpaged', 'nested']) {
      const answer = await run(member, { userId: 'ada' }, ParcelApi);
      assert.ok(!answer.ok, member);
      testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' })(answer.error);
    }
  });

  test('[security-t300] a plain record passes, also with a field its class does not name', async () => {
    testMatch.like(await run('one', { userId: 'ada' }, ParcelApi), { ok: true });
  });
});
