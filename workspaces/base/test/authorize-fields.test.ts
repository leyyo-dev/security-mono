import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  arrayType,
  defineView,
  Dto,
  Expose,
  Field,
  Fqn,
  generic,
  logger,
  Output,
  toNode,
} from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import {
  Allow,
  Authenticate,
  Authorize,
  CanView,
  LoadSubject,
  Policy,
  PolicyDeniedError,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('authorize-fields');

defineView(true, 'authorize.fields.View', 'full');

@Fqn('authorize.fields.Owner')
class Owner {
  @Field('string')
  id!: string;
  @Field('string')
  name!: string;
  @Field('string | undefined')
  @CanView({ role: ['hr'] })
  salary?: string;
}

/** No record of its own; holds one. */
@Fqn('authorize.fields.Address')
class Address {
  @Field('string')
  city!: string;
  @Field('authorize.fields.Owner | undefined')
  contact?: Owner;
}

/** Holds one too, under another name. */
@Fqn('authorize.fields.Depot')
class Depot {
  @Field('string')
  code!: string;
  @Field('authorize.fields.Owner | undefined')
  keeper?: Owner;
}

@Fqn('authorize.fields.Van')
class Van {
  @Field("'van'")
  kind!: 'van';
  @Field('string')
  plate!: string;
}

@Fqn('authorize.fields.Ship')
class Ship {
  @Field("'ship'")
  kind!: 'ship';
  @Field('string')
  plate!: string;
}

@Fqn('authorize.fields.Crate')
class Crate {
  @Field('string')
  id!: string;
  @Field('string')
  state!: string;
  @Field('authorize.fields.Owner | undefined')
  owner?: Owner;
  @Field('authorize.fields.Crate | undefined')
  parent?: Crate;
  @Field('authorize.fields.Crate[] | undefined')
  kids?: Crate[];
  @Field('Set<authorize.fields.Owner> | undefined')
  viewers?: Set<Owner>;
  @Field('Map<string, authorize.fields.Owner> | undefined')
  byRole?: Map<string, Owner>;
  @Field('Record<string, authorize.fields.Owner> | undefined')
  byName?: Record<string, Owner>;
  @Field('authorize.fields.Address | undefined')
  address?: Address;
  @Field('authorize.fields.Address[] | undefined')
  stops?: Address[];
  @Field('authorize.fields.Van | authorize.fields.Ship | undefined')
  carrier?: Van | Ship;
  @Field('authorize.fields.Address | authorize.fields.Depot | undefined')
  place?: Address | Depot;
  @Field('unknown')
  extra?: unknown;
  @Field('authorize.fields.Owner | undefined')
  @CanView({ role: ['hr'] })
  buyer?: Owner;
  @Field('authorize.fields.Owner | undefined')
  @Expose(true, 'full')
  seller?: Owner;
}

/** The output of a crate that shows little of it. */
class CrateView {
  @Field('string')
  id!: string;
  @Field('authorize.fields.Address | undefined')
  address?: Address;
}

@Dto({ params: ['T'] })
class Page<T> {
  @Field('T[]')
  items!: T[];
  @Field('unknown')
  pagination: unknown;
}

/** How often each policy was asked. */
let asked: object[] = [];

@Policy(Crate)
class CratePolicy {
  @Allow('read')
  shown(crate: Crate): boolean {
    asked.push(crate);
    return crate.state !== 'hidden';
  }
}

@Policy(Owner)
class OwnerPolicy {
  @Allow('read')
  shown(owner: Owner): boolean {
    asked.push(owner);
    return owner.name !== 'hidden';
  }
}

@Policy(Van)
class VanPolicy {
  @Allow('read')
  none(): boolean {
    return false;
  }
}

@Policy(Ship)
class ShipPolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}

/** Shows what it holds only by its `toJSON`. */
class Quiet {
  readonly #held: unknown;
  constructor(held: unknown) {
    this.#held = held;
  }
  toJSON(): unknown {
    return { held: this.#held };
  }
}

const ADA = { id: 'o1', name: 'Ada' };
const HIDDEN = { id: 'secret-id', name: 'hidden' };
const SEEN = { id: 'c1', state: 'open' };
const owner = (row: object): Owner => Object.assign(new Owner(), row);
const crate = (more: object = {}): Crate => Object.assign(new Crate(), SEEN, more);
const SECRET_CRATE = { id: 'secret-id', state: 'hidden' };

let shared: unknown;

@Api()
@Authenticate()
@LoadSubject()
class CrateApi {
  @Get('/open')
  @Authorize('read', { record: Crate })
  @Output('any')
  open(): unknown {
    return shared;
  }

  @Get('/as-object')
  @Authorize('read', { record: Crate })
  @Output('object')
  asObject(): unknown {
    return shared;
  }

  @Get('/untold')
  @Authorize('read')
  @Output('any')
  untold(): unknown {
    return shared;
  }

  @Get('/typed')
  @Authorize('read')
  @Output(Crate)
  typed(): unknown {
    return shared;
  }

  @Get('/typed-list')
  @Authorize('read')
  @Output(arrayType(toNode(Crate)))
  typedList(): unknown {
    return shared;
  }

  @Get('/typed-page')
  @Authorize('read')
  @Output(generic(Page, Crate))
  typedPage(): unknown {
    return shared;
  }

  @Get('/viewed')
  @Authorize('read', { record: Crate })
  @Output(CrateView)
  viewed(): unknown {
    return shared;
  }

  @Get('/full')
  @Authorize('read')
  @Output(Crate, { view: 'full' })
  full(): unknown {
    return shared;
  }

  @Get('/vouched')
  @Authorize('read', { record: Crate, others: ['owner', 'kids', 'address', 'extra'] })
  @Output('any')
  vouched(): unknown {
    return shared;
  }

  @Get('/strict')
  @Authorize('read', { record: Crate, list: 'deny' })
  @Output('any')
  strict(): unknown {
    return shared;
  }

  @Get('/other-action')
  @Authorize('export', { record: Crate })
  @Output('any')
  otherAction(): unknown {
    return shared;
  }

  @Get('/stream')
  @Authorize('read', { record: Crate })
  @Output('any')
  async *stream(): AsyncGenerator {
    for (const item of shared as Iterable<unknown>) {
      yield await Promise.resolve(item);
    }
  }
}

attachSecurity({
  authenticate: () => true,
  loadSubject: () => ({ userId: 'ada' }),
});

async function run(member: string, answer: unknown) {
  // Using the classes keeps their registration: nothing else names a policy.
  assert.equal([CratePolicy, OwnerPolicy, VanPolicy, ShipPolicy].length, 4);
  asked = [];
  shared = answer;
  return invokeHandler(CrateApi, member, {});
}

/** What a client reads of an answer. */
async function sent(member: string, answer: unknown): Promise<unknown> {
  const result = await run(member, answer);
  if (!result.ok) {
    throw result.error;
  }
  return JSON.parse(JSON.stringify(result.body));
}

async function refused(member: string, answer: unknown): Promise<PolicyDeniedError> {
  const result = await run(member, answer);
  assert.ok(!result.ok);
  assert.equal(result.status, 403);
  assert.ok(result.error instanceof PolicyDeniedError);
  assert.equal(JSON.stringify([result.body, result.error.toJSON()]).includes('secret-id'), false);
  return result.error;
}

describe('@Authorize and the records in the fields of a record', () => {
  test('[security-t347] a denied record in a single named field refuses the answer', async () => {
    for (const more of [
      { owner: HIDDEN },
      { owner: owner(HIDDEN) },
      { parent: SECRET_CRATE },
      { parent: crate({ parent: SECRET_CRATE }) },
      { address: { city: 'Moda', contact: HIDDEN } },
      { address: Object.assign(new Address(), { city: 'Moda', contact: owner(HIDDEN) }) },
      { extra: owner(HIDDEN) },
      { extra: SECRET_CRATE },
      { extra: { deep: { er: owner(HIDDEN) } } },
      { extra: new Quiet(owner(HIDDEN)) },
    ]) {
      for (const answer of [{ ...SEEN, ...more }, crate(more)]) {
        for (const route of ['open', 'typed']) {
          await refused(route, answer);
        }
        await refused('strict', [answer]);
      }
      await refused('untold', crate(more));
    }
    assert.deepEqual(await sent('open', { ...SEEN, owner: ADA, parent: SEEN }), {
      ...SEEN,
      owner: ADA,
      parent: SEEN,
    });
  });

  test('[security-t348] a denied record is dropped from a list, a set, a map and a dictionary', async () => {
    for (const make of [(row: object) => row, owner]) {
      const [ada, hidden] = [make(ADA), make(HIDDEN)];
      const more = {
        kids: [crate({ id: 'k1', kids: [SECRET_CRATE, crate({ id: 'k2' })] }), crate(SECRET_CRATE)],
        viewers: new Set([hidden, ada]),
        byRole: new Map([
          ['a', ada],
          ['b', hidden],
        ]),
        byName: { a: ada, b: hidden },
        stops: [{ city: 'Moda' }],
        extra: { list: [owner(HIDDEN), 1, null, SECRET_CRATE] },
      };
      const expected = {
        ...SEEN,
        kids: [{ ...SEEN, id: 'k1', kids: [{ ...SEEN, id: 'k2' }] }],
        viewers: [ADA],
        byRole: { a: ADA },
        byName: { a: ADA },
        stops: [{ city: 'Moda' }],
        extra: { list: [1, null] },
      };
      for (const answer of [{ ...SEEN, ...more }, crate(more)]) {
        assert.deepEqual(await sent('open', answer), expected);
        assert.deepEqual(await sent('typed', answer), expected);
        assert.deepEqual(await sent('typedList', [answer]), [expected]);
        assert.deepEqual(await sent('typedPage', { items: [answer], pagination: {} }), {
          items: [expected],
          pagination: {},
        });
        await refused('strict', answer);
      }
    }
    // A record in a dropped one is not asked to refuse.
    assert.deepEqual(await sent('open', crate({ kids: [{ ...SECRET_CRATE, owner: HIDDEN }] })), {
      ...SEEN,
      kids: [],
    });
  });

  test('[security-t349] the objects of the handler are never changed, and the copies keep their class', async () => {
    const gone = crate(SECRET_CRATE);
    const kept = crate({ id: 'k1', owner: owner(ADA) });
    const kids = Object.freeze([gone, kept]);
    const answer = Object.freeze(crate({ kids, address: Object.freeze({ city: 'Moda' }) }));
    const result = await run('open', answer);
    assert.ok(result.ok);
    assert.deepEqual([...kids], [gone, kept]);
    assert.equal(answer.kids, kids);
    assert.deepEqual(Object.keys(JSON.parse(JSON.stringify(result.body)) as object), [
      'id',
      'state',
      'kids',
      'address',
    ]);
    // A field rule of the class still hides: the copy is an instance.
    const priced = crate({ kids: [gone], owner: owner({ ...ADA, salary: '9' }) });
    assert.deepEqual(await sent('open', priced), { ...SEEN, kids: [], owner: ADA });
  });

  test('[security-t350] an object with a toJSON is checked by its answer and by its own fields', async () => {
    // `object` sends the answer of a toJSON, `any` the own fields.
    assert.deepEqual(await sent('asObject', { ...SEEN, extra: new Quiet([owner(HIDDEN), 'x']) }), {
      ...SEEN,
      extra: { held: ['x'] },
    });
    for (const route of ['open', 'asObject']) {
      await refused(route, { ...SEEN, extra: { toJSON: () => owner(HIDDEN) } });
      await refused(route, { ...SEEN, extra: { held: owner(HIDDEN), toJSON: () => 'x' } });
    }
    const loud = { held: [owner(HIDDEN), 1], toJSON: () => ({ told: [owner(HIDDEN), 2] }) };
    assert.deepEqual(await sent('open', { ...SEEN, extra: loud }), {
      ...SEEN,
      extra: { held: [1] },
    });
    assert.deepEqual(await sent('asObject', { ...SEEN, extra: loud }), {
      ...SEEN,
      extra: { told: [2] },
    });
    const self = { ...ADA, toJSON: () => self };
    assert.deepEqual(await sent('asObject', { ...SEEN, owner: self }), { ...SEEN, owner: ADA });
    // The record is told by itself, not by the few fields it is sent with.
    const brief = Object.assign(owner(ADA), { toJSON: () => ({ id: 'o1' }) });
    assert.deepEqual(await sent('asObject', { ...SEEN, owner: brief }), {
      ...SEEN,
      owner: { id: 'o1' },
    });
  });

  test('[security-t351] what the output drops or hides is not checked', async () => {
    const hidden = owner(HIDDEN);
    // A field the output type does not have.
    assert.deepEqual(await sent('viewed', crate({ owner: hidden, kids: [SECRET_CRATE] })), {
      id: 'c1',
    });
    await refused('viewed', crate({ address: { city: 'Moda', contact: hidden } }));
    // A key a nested class does not name.
    assert.deepEqual(await sent('typed', crate({ address: { city: 'Moda', other: hidden } })), {
      ...SEEN,
      address: { city: 'Moda' },
    });
    await refused('open', crate({ address: { city: 'Moda', other: hidden } }));
    // A field rule and a view.
    assert.deepEqual(await sent('typed', crate({ buyer: hidden, seller: hidden })), SEEN);
    assert.deepEqual(await sent('open', crate({ buyer: hidden, seller: hidden })), SEEN);
    // An older core sends every field of an instance under the type `object`.
    await refused('asObject', crate({ buyer: hidden }));
    await refused('asObject', crate({ seller: hidden }));
    await refused('full', crate({ seller: hidden }));
    // A plain object of an untyped answer is sent whole.
    await refused('open', { ...SEEN, buyer: hidden });
  });

  test('[security-t352] each distinct record is asked once in a call, with the records of the answer', async () => {
    const ada = owner(ADA);
    const parent = crate({ id: 'p', owner: ada });
    const rows = [1, 2, 3].map((n) => crate({ id: `r${String(n)}`, parent, owner: ada }));
    parent.extra = { first: ada };
    const result = await run('open', [...rows, parent, parent]);
    assert.ok(result.ok);
    assert.equal(asked.length, new Set(asked).size);
    assert.deepEqual(new Set(asked), new Set([...rows, parent, ada]));
  });

  test('[security-t353] a record that holds itself ends', async () => {
    const top = crate({ id: 'top' });
    const kid = crate({ id: 'kid', parent: top });
    top.kids = [kid, crate({ ...SECRET_CRATE, parent: top })];
    // The circle itself is the error of the pipeline, not of the check.
    const result = await run('open', top);
    assert.ok(!result.ok);
    testMatch.error({ code: 'leyyo.core.handler.circular-output' })(result.error);
    assert.deepEqual(await sent('viewed', top), { id: 'top' });
    let chain = crate();
    for (let level = 0; level < 20; level++) {
      chain = crate({ kids: [chain] });
    }
    assert.ok((await run('open', chain)).ok);
    for (let level = 0; level < 50; level++) {
      chain = crate({ kids: [chain] });
    }
    testMatch.like(await run('open', chain), { ok: false, status: 500 });
  });

  test('[security-t354] a union is told by the fields and the literals of its members', async () => {
    const ship = { kind: 'ship', plate: '34' };
    assert.deepEqual(await sent('open', { ...SEEN, carrier: ship }), { ...SEEN, carrier: ship });
    await refused('open', { ...SEEN, carrier: { kind: 'van', plate: '34' } });
    // Members without a policy, with a record in the second one.
    await refused('open', { ...SEEN, place: { code: 'd1', keeper: HIDDEN } });
    await refused('typed', { ...SEEN, place: { city: 'Moda', contact: HIDDEN } });
  });

  test('[security-t355] a field in others is vouched for by the handler, also with an instance in it', async () => {
    const more = {
      owner: owner(HIDDEN),
      kids: [crate({ ...SECRET_CRATE, owner: owner(HIDDEN) })],
      address: { city: 'Moda', contact: HIDDEN },
      extra: owner(HIDDEN),
    };
    for (const answer of [{ ...SEEN, ...more }, crate(more)]) {
      assert.ok((await run('vouched', answer)).ok);
      assert.ok((await run('vouched', { items: [answer], pagination: {} })).ok);
    }
    // Only for a field of the record of the answer, and only for the ones named.
    await refused('vouched', { ...SEEN, parent: { ...SEEN, owner: HIDDEN } });
    assert.deepEqual(
      await sent('vouched', { ...SEEN, stops: [{ city: 'Moda', contact: HIDDEN }] }),
      { ...SEEN, stops: [] },
    );
    // A key the class does not name holds no record; an instance there is refused as before.
    testMatch.like(await run('vouched', { ...SEEN, unnamed: owner(HIDDEN) }), { status: 500 });
  });

  test('[security-t356] the refusal names the field and the ways out on the server, not to the caller', async () => {
    const error = await refused('strict', {
      ...SEEN,
      stops: [{ city: 'Moda', contact: HIDDEN }],
    });
    testMatch.like(error.params, {
      action: 'read',
      policy: 'OwnerPolicy',
      $field: 'stops[].contact',
      $fix: testMatch.text(/stops\[\]\.contact.*others: \['stops'\]/),
    });
    assert.equal(JSON.stringify(error.toPublicJSON()).includes('stops'), false);
  });

  test('[security-t357] the policy of a nested record is asked for the action of the endpoint', async () => {
    const error = await refused('open', { ...SEEN, owner: HIDDEN });
    assert.equal(error.params['action'], 'read');
    // The crate itself has no rule for it either.
    testMatch.like(await run('otherAction', SEEN), { ok: false, status: 403 });
  });

  test('[security-t358] a record of a stream that holds a denied one is left out', async () => {
    const read = async (items: Iterable<unknown>): Promise<unknown[]> => {
      const result = await run('stream', items);
      assert.ok(result.ok);
      const read: unknown[] = [];
      assert.ok(result.stream !== undefined);
      for await (const item of result.stream) {
        read.push(JSON.parse(JSON.stringify(item)));
      }
      return read;
    };
    assert.deepEqual(await read([crate({ kids: [SECRET_CRATE] }), SEEN]), [
      { ...SEEN, kids: [] },
      SEEN,
    ]);
    assert.deepEqual(await read([crate({ owner: owner(HIDDEN) }), SEEN]), [SEEN]);
    // One object filled again for each row is asked for each.
    const refill = function* (): Generator {
      const row = { ...SEEN };
      yield row;
      yield Object.assign(row, SECRET_CRATE);
    };
    assert.deepEqual(await read(refill()), [SEEN]);
  });

  test('[security-t367] a denied record in a single field takes out the entry of the list of the answer', async () => {
    for (const more of [
      { owner: HIDDEN },
      { parent: { ...SEEN, parent: SECRET_CRATE } },
      { address: { city: 'Moda', contact: HIDDEN } },
      { extra: owner(HIDDEN) },
      { extra: { deep: { er: owner(HIDDEN) } } },
      { extra: new Quiet(owner(HIDDEN)) },
    ]) {
      for (const bad of [{ ...SEEN, ...more }, crate(more)]) {
        for (const route of ['open', 'typedList']) {
          assert.deepEqual(await sent(route, [bad, SEEN]), [SEEN]);
          assert.deepEqual(await sent(route, [bad]), []);
        }
        const page = (items: object[]) => ({
          items,
          pagination: { limit: 2, offset: 0, total: 9 },
        });
        // As for a record of the page that is denied itself.
        assert.deepEqual(
          await sent('open', page([bad, SEEN])),
          await sent('open', page([SECRET_CRATE, SEEN])),
        );
        assert.deepEqual(await sent('typedPage', { items: [bad, SEEN], pagination: {} }), {
          items: [SEEN],
          pagination: {},
        });
        await refused('strict', [SEEN, bad]);
        await refused('open', bad);
      }
    }
    const bad = crate({ owner: HIDDEN });
    assert.deepEqual(await sent('open', new Set([bad, crate()])), [SEEN]);
    assert.deepEqual(await sent('open', new Map([['a', bad] as const, ['b', crate()] as const])), {
      b: SEEN,
    });
  });

  test('[security-t368] of nested lists the innermost entry that holds the denied record goes', async () => {
    const line = (contact: object) => ({ city: 'Moda', contact });
    const good = { ...SEEN, stops: [line(ADA)] };
    for (const route of ['open', 'typedList']) {
      assert.deepEqual(await sent(route, [{ ...SEEN, stops: [line(HIDDEN), line(ADA)] }, good]), [
        good,
        good,
      ]);
    }
    const kid = { ...SEEN, id: 'k', owner: HIDDEN };
    assert.deepEqual(
      await sent('open', {
        ...SEEN,
        kids: [
          { ...SEEN, kids: [kid, SEEN] },
          { ...SEEN, parent: kid },
        ],
      }),
      { ...SEEN, kids: [{ ...SEEN, kids: [SEEN] }] },
    );
    // An object of an open field is no dictionary; a list and a map there are.
    await refused('open', { ...SEEN, extra: { a: { in: owner(HIDDEN) }, b: 1 } });
    assert.deepEqual(
      await sent('open', {
        ...SEEN,
        extra: { list: [{ in: owner(HIDDEN) }, 1], map: new Map([['a', crate(kid)]]) },
      }),
      { ...SEEN, extra: { list: [1], map: {} } },
    );
  });

  test('[security-t369] a record met on two paths and a circle lose only the entries that hold a denied one', async () => {
    // One object as a single relation of one row and in a list of another.
    const shared = crate({ id: 's', owner: owner(HIDDEN) });
    assert.deepEqual(
      await sent('open', [crate({ parent: shared }), crate({ kids: [shared, crate()] }), shared]),
      [{ ...SEEN, kids: [SEEN] }],
    );
    // A kid that points back up goes with what it holds; the top stays when only a kid is denied.
    const top = crate({ id: 'top' });
    const bad = crate({ id: 'bad', parent: top, owner: owner(HIDDEN) });
    const kid = crate({ id: 'kid' });
    top.kids = [bad, kid];
    assert.deepEqual(await sent('open', top), {
      ...SEEN,
      id: 'top',
      kids: [{ ...SEEN, id: 'kid' }],
    });
    assert.deepEqual(top.kids, [bad, kid]);
    // Here the top itself holds it, so each kid that points at the top would send it.
    top.kids = [kid];
    kid.parent = top;
    top.owner = owner(HIDDEN);
    await refused('open', top);
    assert.deepEqual(await sent('open', [top, crate()]), [SEEN]);
  });

  test('[security-t370] vouched fields, copies and toJSON answers keep working in a list', async () => {
    const vouched = { ...SEEN, owner: HIDDEN };
    assert.deepEqual(await sent('vouched', [vouched, { ...vouched, parent: vouched }]), [vouched]);
    // The answer of a toJSON holds it in a single field.
    const loud = { ...SEEN, toJSON: () => ({ ...SEEN, owner: owner(HIDDEN) }) };
    assert.deepEqual(await sent('asObject', { ...SEEN, kids: [loud, SEEN] }), {
      ...SEEN,
      kids: [SEEN],
    });
    const rows = Object.freeze([
      Object.freeze(crate({ owner: owner(HIDDEN) })),
      Object.freeze(crate({ id: 'c2', kids: Object.freeze([crate({ owner: owner(HIDDEN) })]) })),
    ]);
    const result = await run('open', rows);
    assert.ok(result.ok);
    assert.deepEqual(JSON.parse(JSON.stringify(result.body)), [{ ...SEEN, id: 'c2', kids: [] }]);
    assert.equal(rows.length, 2);
    assert.equal(rows[1]?.kids?.length, 1);
    // A mistake of the developer still fails the answer.
    testMatch.like(await run('open', [{ ...SEEN, unnamed: owner(HIDDEN) }, SEEN]), { status: 500 });
  });

  test('[security-t371] the security log names the field of the left out entries once for an answer', async () => {
    const lines = logger.$testCapture();
    try {
      const rows = Array.from({ length: 50 }, () => ({ ...SEEN, owner: { ...HIDDEN } }));
      const stops = [{ city: 'Moda', contact: HIDDEN }];
      assert.deepEqual(await sent('open', [...rows, { ...SEEN, stops }, SECRET_CRATE]), [
        { ...SEEN, stops: [] },
      ]);
      const told = lines.map((l) => l.fields ?? {}).filter((d) => typeof d['fix'] === 'string');
      testMatch.like(told, [
        {
          action: 'read',
          policy: 'OwnerPolicy',
          field: 'owner',
          fix: testMatch.text(/others: \['owner'\]/),
        },
        { field: 'stops[].contact', fix: testMatch.text(/others: \['stops'\]/) },
      ]);
      assert.equal(told.length, 2);
    } finally {
      logger.$testReset();
    }
  });
});
