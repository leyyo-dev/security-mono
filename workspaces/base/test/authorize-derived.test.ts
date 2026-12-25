import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  classNode,
  Field,
  Fqn,
  IntersectionType,
  OmitType,
  Output,
  PartialType,
  PickType,
  refType,
  RequiredType,
  unionType,
} from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import {
  Allow,
  Authenticate,
  Authorize,
  Deny,
  LoadSubject,
  Policy,
  PolicyDeniedError,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('authorize-derived');

const maybe = (cls: Parameters<typeof classNode>[0]) =>
  unionType(classNode(cls), refType('undefined'));

@Fqn('authorize.derived.Owner')
class Owner {
  @Field('string')
  id!: string;
  @Field('string')
  name!: string;
  @Field('string | undefined')
  note?: string;
}

@Fqn('authorize.derived.Address')
class Address {
  @Field('string')
  city!: string;
  @Field('authorize.derived.Owner | undefined')
  contact?: Owner;
}

@Fqn('authorize.derived.Depot')
class Depot {
  @Field('string')
  code!: string;
  @Field('authorize.derived.Owner | undefined')
  keeper?: Owner;
}

@Fqn('authorize.derived.PartialOwner')
class PartialOwner extends PartialType(Owner) {}
@Fqn('authorize.derived.PickedOwner')
class PickedOwner extends PickType(Owner, ['id', 'name']) {}
/** Without an FQN, made of a class that was made too. */
class DeepOwner extends RequiredType(OmitType(PartialType(Owner), ['note'])) {}
class OwnerAtDepot extends IntersectionType(Depot, Owner) {}
@Fqn('authorize.derived.BriefOwner')
class BriefOwner extends PickType(Owner, ['id']) {}
/** Without a base with a policy. */
class BriefAddress extends PickType(Address, ['city', 'contact']) {}

@Fqn('authorize.derived.Crate')
class Crate {
  @Field('string')
  id!: string;
  @Field('string')
  state!: string;
  @Field('Partial<authorize.derived.Owner> | undefined')
  partial?: unknown;
  @Field('Required<authorize.derived.Owner> | undefined')
  required?: unknown;
  @Field("Pick<authorize.derived.Owner, 'id' | 'name'> | undefined")
  pick?: unknown;
  @Field("Omit<authorize.derived.Owner, 'note'> | undefined")
  omit?: unknown;
  @Field("Partial<Pick<authorize.derived.Owner, 'id' | 'name'>> | undefined")
  nested?: unknown;
  @Field('MergePatch<authorize.derived.Owner> | undefined')
  patch?: unknown;
  @Field('Partial<authorize.derived.Owner> | string | undefined')
  orText?: unknown;
  @Field('Partial<authorize.derived.Owner>[] | undefined')
  partials?: unknown[];
  @Field('Partial<authorize.derived.Address> | undefined')
  place?: unknown;
  @Field(maybe(PartialOwner))
  partialClass?: unknown;
  @Field(maybe(PickedOwner))
  pickClass?: unknown;
  @Field(maybe(DeepOwner))
  deepClass?: unknown;
  @Field(maybe(OwnerAtDepot))
  bothClass?: unknown;
  @Field(maybe(BriefAddress))
  addressClass?: unknown;
  @Field("Pick<authorize.derived.Owner, 'id'> | undefined")
  brief?: unknown;
  @Field("Pick<authorize.derived.Owner, 'id'>[] | undefined")
  briefs?: unknown[];
  @Field('authorize.derived.BriefOwner | undefined')
  briefClass?: unknown;
  @Field('[authorize.derived.Owner, string] | undefined')
  pair?: unknown;
  @Field('[string, authorize.derived.Owner[]] | undefined')
  group?: unknown;
  @Field('authorize.derived.Address | authorize.derived.Depot | undefined')
  either?: unknown;
  @Field('authorize.derived.Owner[] | undefined')
  owners?: Owner[];
  @Field('authorize.derived.Crate[] | undefined')
  kids?: unknown[];
  @Field('unknown')
  extra?: unknown;
}

/** What the rule of an owner does: a test sets it. */
let ownerRule = (o: Owner): boolean | Promise<boolean> => o.name !== 'hidden';
let isDenied: (o: Owner) => boolean = () => false;

@Policy(Crate)
class CratePolicy {
  @Allow('read')
  shown(crate: Crate): boolean {
    return crate.state !== 'hidden';
  }
}

@Policy(Owner)
class OwnerPolicy {
  @Deny('read')
  denied(owner: Owner): boolean {
    return isDenied(owner);
  }
  @Allow('read')
  shown(owner: Owner): boolean | Promise<boolean> {
    return ownerRule(owner);
  }
}

const ADA = { id: 'o1', name: 'Ada' };
const HIDDEN = { id: 'secret-id', name: 'hidden' };
const SEEN = { id: 'c1', state: 'open' };
const made = <T extends object>(cls: new () => T, row: object): T => Object.assign(new cls(), row);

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

  @Get('/typed')
  @Authorize('read')
  @Output(Crate)
  typed(): unknown {
    return shared;
  }

  @Get('/vouched')
  @Authorize('read', { record: Crate, others: ['brief', 'briefClass'] })
  @Output('any')
  vouched(): unknown {
    return shared;
  }
}

attachSecurity({
  authenticate: () => true,
  loadSubject: () => ({ userId: 'ada' }),
});

async function run(member: string, more: object) {
  // Using the classes keeps their registration: nothing else names a policy.
  assert.equal([CratePolicy, OwnerPolicy].length, 2);
  shared = { ...SEEN, ...more };
  return invokeHandler(CrateApi, member, {});
}

/** What a client reads of the fields beside `SEEN`. */
async function sent(member: string, more: object): Promise<unknown> {
  const result = await run(member, more);
  if (!result.ok) {
    throw result.error;
  }
  const { id, state, ...rest } = JSON.parse(JSON.stringify(result.body)) as Record<string, unknown>;
  assert.deepEqual({ id, state }, SEEN);
  return rest;
}

async function refused(member: string, more: object): Promise<PolicyDeniedError> {
  const result = await run(member, more);
  assert.ok(!result.ok, JSON.stringify(more));
  assert.ok(result.error instanceof PolicyDeniedError, String(result.error));
  assert.equal(JSON.stringify([result.body, result.error.toJSON()]).includes('secret-id'), false);
  return result.error;
}

async function withRule(rule: typeof ownerRule, check: () => Promise<void>): Promise<void> {
  const [before, beforeDeny] = [ownerRule, isDenied];
  ownerRule = rule;
  try {
    await check();
  } finally {
    ownerRule = before;
    isDenied = beforeDeny;
  }
}

describe('@Authorize and records of a type made from their class', () => {
  test('[security-t361] a utility type and a class made by one are decided by the policy of their base', async () => {
    for (const field of ['partial', 'required', 'pick', 'omit', 'nested', 'patch', 'orText']) {
      for (const route of ['open', 'typed']) {
        await refused(route, { [field]: HIDDEN });
        const ada = field === 'required' ? { ...ADA, note: 'x' } : ADA;
        assert.deepEqual(await sent(route, { [field]: ada }), { [field]: ada });
        await refused(route, { [field]: made(Owner, HIDDEN) });
      }
    }
    for (const [field, cls] of [
      ['partialClass', PartialOwner],
      ['pickClass', PickedOwner],
      ['deepClass', DeepOwner],
      ['bothClass', OwnerAtDepot],
    ] as const) {
      const more = field === 'bothClass' ? { code: 'd1' } : {};
      for (const route of ['open', 'typed']) {
        await refused(route, { [field]: { ...HIDDEN, ...more } });
        await refused(route, { [field]: made(cls, { ...HIDDEN, ...more }) });
        assert.deepEqual(await sent(route, { [field]: made(cls, { ...ADA, ...more }) }), {
          [field]: { ...ADA, ...more },
        });
      }
      await refused('open', { extra: made(cls, HIDDEN) });
    }
    // The fields of a class without a policy keep their types.
    await refused('open', { place: { contact: HIDDEN } });
    await refused('typed', { place: { contact: HIDDEN } });
    await refused('open', { addressClass: { city: 'Moda', contact: HIDDEN } });
    // In a list, and in the lists of the records in one.
    assert.deepEqual(await sent('open', { partials: [HIDDEN, ADA] }), { partials: [ADA] });
    assert.deepEqual(await sent('open', { kids: [{ ...SEEN, partials: [HIDDEN] }] }), {
      kids: [{ ...SEEN, partials: [] }],
    });
    assert.deepEqual(await sent('open', { kids: [{ ...SEEN, pick: HIDDEN }, SEEN] }), {
      kids: [SEEN],
    });
    // An instance of such a class under a key the record does not name.
    testMatch.like(await run('open', { unnamed: made(PickedOwner, HIDDEN) }), {
      ok: false,
      status: 500,
    });
  });

  test('[security-t362] a rule that reads a field the type left out refuses the record', async () => {
    const left = { id: 'secret-id' };
    for (const route of ['open', 'typed']) {
      for (const more of [{ brief: left }, { briefClass: left }]) {
        const error = await refused(route, more);
        testMatch.like(error.params, { $hint: testMatch.text(/reads name\b/) });
      }
      await refused(route, { briefClass: made(BriefOwner, left) });
      assert.deepEqual(await sent(route, { briefs: [left, left] }), { briefs: [] });
      assert.deepEqual(await sent(route, { kids: [{ ...SEEN, brief: left }, SEEN] }), {
        kids: [SEEN],
      });
      // A field its class requires and the row does not have.
      await refused(route, { partial: left });
    }
    // One the row has though the type left it out decides, and the output drops it.
    assert.deepEqual(await sent('typed', { brief: ADA }), { brief: { id: 'o1' } });
    await refused('typed', { brief: HIDDEN });
    // However the rule reads it.
    for (const rule of [
      (o: Owner) => !('name' in o),
      (o: Owner) => !Object.hasOwn(o, 'name'),
      (o: Owner) => Object.keys(o).length < 9,
      (o: Owner) => o.note === undefined,
      (o: Owner) => o.name.length > 0,
      async (o: Owner) => {
        await Promise.resolve();
        return o.name !== 'hidden';
      },
    ]) {
      await withRule(rule, async () => {
        await refused('open', { brief: left });
      });
    }
    await withRule(
      () => true,
      async () => {
        isDenied = (o) => o.name === 'hidden';
        await refused('open', { brief: left });
      },
    );
    // A rule that does not read it decides, and so does one that reads an optional field kept.
    await withRule(
      (o) => o.id !== 'o1',
      async () => {
        assert.deepEqual(await sent('open', { brief: { id: 'o2' } }), { brief: { id: 'o2' } });
        await refused('open', { brief: { id: 'o1' } });
      },
    );
    await withRule(
      (o) => o.note === undefined,
      async () => {
        assert.deepEqual(await sent('open', { partial: ADA }), { partial: ADA });
      },
    );
    // A field the handler vouches for is not asked.
    assert.deepEqual(await sent('vouched', { brief: { id: 'o1' }, briefClass: { id: 'o1' } }), {
      brief: { id: 'o1' },
      briefClass: { id: 'o1' },
    });
    // An error of the rule itself stays one.
    await withRule(
      () => {
        throw new RangeError('store');
      },
      async () => {
        const result = await run('open', { brief: left });
        assert.ok(!result.ok);
        assert.equal((result.error as Error).message, 'store');
      },
    );
  });

  test('[security-t363] the elements of a tuple have the types of their places', async () => {
    for (const route of ['open', 'typed']) {
      await refused(route, { pair: [HIDDEN, 'x'] });
      assert.deepEqual(await sent(route, { kids: [{ ...SEEN, pair: [HIDDEN, 'x'] }, SEEN] }), {
        kids: [SEEN],
      });
      assert.deepEqual(await sent(route, { pair: [ADA, 'x'] }), { pair: [ADA, 'x'] });
      assert.deepEqual(await sent(route, { group: ['x', [HIDDEN, ADA]] }), {
        group: ['x', [ADA]],
      });
    }
  });

  test('[security-t364] the copy of a list, a set and a map answers as its own toJSON did', async () => {
    const hidden = made(Owner, HIDDEN);
    const ada = made(Owner, ADA);
    const rows = { toJSON: () => ({ rows: [hidden, ada, 1] }) };
    for (const extra of [
      Object.assign([1, hidden], rows),
      Object.assign(new Set([1, hidden]), rows),
      Object.assign(new Map([['a', hidden]]), rows),
      { list: [hidden], ...rows },
      Object.freeze({ list: [hidden], ...rows }),
    ]) {
      assert.deepEqual(await sent('asObject', { extra }), { extra: { rows: [ADA, 1] } });
    }
    // One that answers no object, and one that answers itself.
    for (const make of [() => [hidden, ada], () => new Set([hidden, ada])]) {
      assert.deepEqual(
        await sent('asObject', { extra: Object.assign(make(), { toJSON: () => 'two' }) }),
        { extra: 'two' },
      );
    }
    const list: object = Object.assign([hidden, ada], { toJSON: () => list });
    assert.deepEqual(await sent('asObject', { extra: list }), { extra: [ADA] });
    const row: object = { list: [hidden, ada], toJSON: () => row };
    assert.deepEqual(await sent('asObject', { extra: row }), { extra: { list: [ADA] } });
  });

  test('[security-t365] a key no member of a union has is dropped by the output, so it is not checked', async () => {
    const other = made(Owner, HIDDEN);
    assert.deepEqual(await sent('typed', { either: { city: 'Moda', other } }), {
      either: { city: 'Moda' },
    });
    assert.deepEqual(await sent('typed', { either: { code: 'd1', other } }), {
      either: { code: 'd1' },
    });
    await refused('typed', { either: { city: 'Moda', contact: HIDDEN } });
    await refused('typed', { either: { code: 'd1', keeper: HIDDEN } });
    await refused('open', { either: { city: 'Moda', other } });
    // Which member the output picks is its own business: a record of any of them is checked.
    await refused('typed', { either: { city: 'Moda', code: 'd1', keeper: HIDDEN } });
    await refused('open', { either: { city: 'Moda', code: 'd1', keeper: HIDDEN } });
  });

  test('[security-t366] a few hundred rules of an answer run at once, and none starts after an error', async () => {
    let [live, peak, started] = [0, 0, 0];
    const owners = Array.from({ length: 2000 }, (_, n) => ({ id: `o${String(n)}`, name: 'x' }));
    const pause = async (): Promise<void> => {
      started++;
      peak = Math.max(peak, ++live);
      await new Promise((done) => setTimeout(done, 1));
      live--;
    };
    await withRule(
      async () => {
        await pause();
        return true;
      },
      async () => {
        assert.ok((await run('open', { owners })).ok);
        assert.deepEqual([peak, started], [256, 2000]);
        started = 0;
      },
    );
    await withRule(
      async (o) => {
        await pause();
        if (o.id === 'o3') {
          throw new RangeError('store');
        }
        return true;
      },
      async () => {
        const result = await run('open', { owners });
        assert.ok(!result.ok);
        assert.equal((result.error as Error).message, 'store');
        await new Promise((done) => setTimeout(done, 30));
        assert.ok(started < 600, String(started));
      },
    );
    // A rule that collects the reads of a tick still reads them together.
    let batches = 0;
    let batch: Promise<void> | undefined;
    await withRule(
      async () => {
        batch ??= new Promise((done) => {
          batches++;
          setImmediate(() => {
            batch = undefined;
            done();
          });
        });
        await batch;
        return true;
      },
      async () => {
        assert.ok((await run('open', { owners })).ok);
        assert.equal(batches, Math.ceil(owners.length / 256));
      },
    );
  });
});
