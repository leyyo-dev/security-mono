import { afterAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';
import {
  cast,
  defineShape,
  Field,
  Fqn,
  Output,
  packageAssets,
  shapeClassOf,
  typeRecords,
  type TypeRecord,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  Allow,
  Authenticate,
  Authorize,
  CanView,
  DenyView,
  LoadPermissions,
  LoadSubject,
  Policy,
  policy,
  type PolicySubject,
} from '@leyyo/security';

// Shapes: DTOs written as interfaces, known to leyyo through the records of `types.json`.

/** A part order of a Velo shop, as an interface DTO. */
interface PartOrder {
  readonly id: number;
  readonly buyerId: string;
  readonly cost: number;
  readonly note?: string;
}

/** A delivery with its part order nested. */
interface Delivery {
  readonly address: string;
  readonly order: PartOrder;
}

/** A list answer of part orders. */
interface PartPage {
  readonly items: PartOrder[];
  readonly pagination: { readonly limit: number; readonly offset: number; readonly total?: number };
}

/** The orders of a fleet; its plan is for buyers. */
interface Fleet {
  readonly orders: readonly PartOrder[];
  readonly plan: string;
}

const RECORDS: Readonly<Record<string, TypeRecord>> = {
  'velo.parts.PartOrder': {
    fields: {
      id: { type: 'number' },
      buyerId: { type: 'string' },
      cost: { type: 'number' },
      note: { type: 'string | undefined' },
    },
  },
  'velo.parts.Delivery': {
    fields: { address: { type: 'string' }, order: { type: 'velo.parts.PartOrder' } },
  },
  'velo.parts.Invoice': {
    fields: { id: { type: 'number' }, buyerId: { type: 'string' } },
  },
  'velo.parts.Page': {
    params: ['T'],
    fields: { items: { type: 'T[]' }, pagination: { type: 'object' } },
  },
  'velo.parts.Fleet': {
    fields: { orders: { type: 'velo.parts.PartOrder[]' }, plan: { type: 'string' } },
  },
  'velo.parts.Loose': {
    fields: { id: { type: 'number' } },
  },
};

const roots: string[] = [];

/** Makes `RECORDS` the records of the application's `assets/leyyo/types.json`. */
function useRecords(): void {
  const dir = mkdtempSync(join(tmpdir(), 'leyyo-security-shape-'));
  roots.push(dir);
  mkdirSync(join(dir, 'leyyo'), { recursive: true });
  writeFileSync(
    join(dir, 'leyyo', 'types.json'),
    JSON.stringify({
      version: 1,
      package: { name: 'app' },
      packages: {},
      types: RECORDS,
      // The signature leyyo extract writes for a handler without @Output.
      handlers: {
        'velo.parts.PartApi.recorded': { input: 'void', output: 'velo.parts.PartOrder[]' },
      },
    }),
  );
  packageAssets.useAppDir(dir);
  typeRecords.$testReset();
}

useRecords();

afterAll(() => {
  packageAssets.$testReset();
  typeRecords.$testReset();
  for (const dir of roots.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The rules of the interfaces, given before any shape is used.
defineShape<PartOrder>('velo.parts.PartOrder', {
  cost: [CanView({ role: ['buyer'] })],
  note: [DenyView({ group: ['contractors'] })],
});

defineShape<Fleet>('velo.parts.Fleet', { plan: [CanView({ role: ['buyer'] })] });

// A policy named by the FQN of a shape: the shape class is made at its first use, later.
@Policy('velo.parts.PartOrder')
class PartOrderPolicy {
  @Allow('read')
  buyer(order: PartOrder, subject: PolicySubject): boolean {
    return order.buyerId === (subject as { readonly userId?: string }).userId;
  }
}

@Policy('velo.parts.Invoice')
class InvoicePolicy {
  @Allow('read')
  everyone(): boolean {
    return true;
  }
}

interface Raw {
  readonly userId?: string;
  readonly roles?: string[];
  readonly groups?: string[];
}

attachSecurity({
  authenticate: (ctx) => (ctx.raw as Raw | undefined)?.userId !== undefined,
  loadPermissions: (ctx) => ({
    permissions: [],
    roles: (ctx.raw as Raw).roles ?? [],
    groups: (ctx.raw as Raw).groups ?? [],
  }),
  loadSubject: (ctx) => ({ userId: (ctx.raw as Raw).userId ?? '' }),
});

const { Api, Get } = httpFixture('shape-test');

@Policy('velo.parts.Fleet')
class FleetPolicy {
  @Allow('read')
  everyone(): boolean {
    return true;
  }
}

const ORDERS: readonly PartOrder[] = [
  { id: 1, buyerId: 'ada', cost: 40, note: 'rush' },
  { id: 2, buyerId: 'bob', cost: 50 },
  { id: 3, buyerId: 'ada', cost: 60 },
];

/** A class DTO that holds a shape. */
class Shipment {
  @Field('string')
  carrier!: string;
  @Field('velo.parts.PartOrder')
  order!: PartOrder;
}

@Api()
@Authenticate()
@LoadPermissions()
@LoadSubject()
@Fqn('velo.parts.PartApi')
class PartApi {
  @Get('/parts/orders/1')
  @Output('velo.parts.PartOrder')
  one(): PartOrder {
    return { id: 1, buyerId: 'ada', cost: 40, note: 'rush' };
  }

  @Get('/parts/deliveries/1')
  @Output('velo.parts.Delivery')
  delivery(): Delivery {
    return { address: 'Moda', order: { id: 1, buyerId: 'ada', cost: 40, note: 'rush' } };
  }

  @Get('/parts/shipments/1')
  @Output(Shipment)
  shipment(): Shipment {
    return Object.assign(new Shipment(), {
      carrier: 'Aras',
      order: { id: 1, buyerId: 'ada', cost: 40 },
    });
  }

  @Get('/parts/orders/read/1')
  @Authorize('read')
  @Output('velo.parts.PartOrder | undefined')
  read(): PartOrder | undefined {
    return ORDERS[0];
  }

  @Get('/parts/orders')
  @Authorize('read')
  @Output('velo.parts.PartOrder[]')
  list(): readonly PartOrder[] {
    return ORDERS;
  }

  @Get('/parts/orders/recorded')
  @Authorize('read')
  recorded(): readonly PartOrder[] {
    return ORDERS;
  }

  @Get('/parts/orders/page')
  @Authorize('read')
  @Output('velo.parts.Page<velo.parts.PartOrder>')
  page(): PartPage {
    return { items: [...ORDERS], pagination: { limit: 10, offset: 0, total: 3 } };
  }

  @Get('/parts/orders/given')
  @Authorize('read', { record: 'velo.parts.PartOrder' })
  @Output('object[]')
  given(): readonly object[] {
    return ORDERS;
  }

  @Get('/parts/fleets/1')
  @Authorize('read', { record: 'velo.parts.Fleet' })
  @Output('any')
  fleet(): unknown {
    return cast({ orders: ORDERS, plan: 'q1' }, 'velo.parts.Fleet');
  }

  @Get('/parts/loose/1')
  @Authorize('read')
  @Output('velo.parts.Loose')
  loose(): object {
    return { id: 1 };
  }
}

const run = (member: string, raw: Raw) => invokeHandler(PartApi, member, raw);

describe('field rules of interface DTOs (shapes)', () => {
  test('[security-t256] a field of an interface output is left out for a caller who may not see it', async () => {
    testMatch.same((await run('one', { userId: 'bob' })).body, {
      id: 1,
      buyerId: 'ada',
      note: 'rush',
    });
    testMatch.same((await run('one', { userId: 'bob', roles: ['buyer'] })).body, {
      id: 1,
      buyerId: 'ada',
      cost: 40,
      note: 'rush',
    });
    const contractor = await run('one', {
      userId: 'bob',
      roles: ['buyer'],
      groups: ['contractors'],
    });
    testMatch.same(contractor.body, { id: 1, buyerId: 'ada', cost: 40 });
  });

  test('[security-t257] a shape nested in a shape or in a class DTO is filtered too', async () => {
    testMatch.same((await run('delivery', { userId: 'bob' })).body, {
      address: 'Moda',
      order: { id: 1, buyerId: 'ada', note: 'rush' },
    });
    testMatch.same((await run('delivery', { userId: 'bob', groups: ['contractors'] })).body, {
      address: 'Moda',
      order: { id: 1, buyerId: 'ada' },
    });
    testMatch.same((await run('shipment', { userId: 'bob' })).body, {
      carrier: 'Aras',
      order: { id: 1, buyerId: 'ada' },
    });
    testMatch.same((await run('shipment', { userId: 'bob', roles: ['buyer'] })).body, {
      carrier: 'Aras',
      order: { id: 1, buyerId: 'ada', cost: 40 },
    });
  });
});

describe('policies of interface DTOs (shapes)', () => {
  test('[security-t258] @Policy names a shape by its FQN; @Authorize finds it by the output type', async () => {
    testMatch.like(await run('read', { userId: 'ada' }), { ok: true, body: { id: 1 } });
    testMatch.like(await run('read', { userId: 'bob' }), {
      status: 403,
      body: { name: 'leyyo.security.PolicyDeniedError' },
    });
    const listed = await run('list', { userId: 'ada' });
    testMatch.same(
      (listed.body as PartOrder[]).map((o) => o.id),
      [1, 3],
    );
    const page = await run('page', { userId: 'bob' });
    testMatch.like(page, { ok: true, body: { pagination: { more: false } } });
    testMatch.same(
      (page.body as PartPage).items.map((o) => o.id),
      [2],
    );
    testMatch.same(
      ((await run('given', { userId: 'bob' })).body as PartOrder[]).map((o) => o.id),
      [2],
    );
  });

  test('[security-t261] without @Output the output type comes from the signature in types.json', async () => {
    testMatch.same(
      ((await run('recorded', { userId: 'bob' })).body as PartOrder[]).map((o) => o.id),
      [2],
    );
  });

  test('[security-t259] the engine takes a shape by its FQN or by its class, the policy found lazily', async () => {
    const ada: PolicySubject = { userId: 'ada' };
    assert.equal(await policy.for('velo.parts.PartOrder').can('read', ORDERS[0], ada), true);
    assert.equal(await policy.for('velo.parts.PartOrder').can('read', ORDERS[1], ada), false);
    const shape = shapeClassOf('velo.parts.Invoice');
    assert.ok(shape !== undefined);
    assert.equal(policy.policyOf(shape), InvoicePolicy);
    assert.equal(policy.policyOf('velo.parts.PartOrder'), PartOrderPolicy);
    // A record of the shape class itself is found by its class.
    const invoice = Object.assign(Object.create(shape.prototype as object) as object, { id: 1 });
    assert.equal(await policy.can('read', invoice, ada), true);
  });

  test('[security-t260] an output without a policy, an unknown FQN and a bad FQN are developer errors', async () => {
    testMatch.like(await run('loose', { userId: 'ada' }), { ok: false, status: 500 });
    assert.equal(
      testTool.codeOf(() => policy.policyOf('velo.parts.Loose')),
      'leyyo.security.policy.missing',
    );
    assert.equal(
      await testTool.rejectionCodeOf(() =>
        policy.for('velo.parts.Nowhere').can('read', {}, { userId: 'ada' }),
      ),
      'leyyo.security.policy.unknown-record',
    );
    assert.equal(
      testTool.codeOf(() => Policy('not a name')),
      'leyyo.security.policy.no-record',
    );
    assert.equal(
      testTool.codeOf(() => {
        @Policy('velo.parts.PartOrder')
        class SecondPolicy {}
        return SecondPolicy;
      }),
      'leyyo.security.policy.duplicate',
    );
  });

  test('[security-t359] a cast shape keeps its field rules when its list loses a denied record', async () => {
    assert.equal(FleetPolicy.name, 'FleetPolicy');
    const seen = await run('fleet', { userId: 'ada' });
    assert.ok(seen.ok);
    testMatch.like(seen.body, { orders: [{ id: 1 }, { id: 3 }] });
    assert.deepEqual(Object.keys(seen.body as object), ['orders']);
    testMatch.like(await run('fleet', { userId: 'ada', roles: ['buyer'] }), {
      ok: true,
      body: { plan: 'q1' },
    });
  });
});
