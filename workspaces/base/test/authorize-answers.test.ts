import { Readable } from 'node:stream';
import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  AllowExtraProperties,
  arrayType,
  defineInterceptor,
  Dto,
  Field,
  generic,
  Output,
  toNode,
  unionType,
  refType,
  type HandlerContext,
} from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import {
  Allow,
  Authenticate,
  Authorize,
  CanView,
  Deny,
  LoadSubject,
  Policy,
  PolicyDeniedError,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('authorize-answers');

class Crate {
  @Field('string')
  id!: string;
  @Field('string')
  state!: string;
}

@Policy(Crate)
class CratePolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }

  @Deny('read')
  hidden(crate: Crate): boolean {
    return crate.state === 'hidden';
  }
}

/** A record class of its own, with its own policy. */
class Pallet {
  @Field('string')
  code!: string;
}

@Policy(Pallet)
class PalletPolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }

  @Deny('read')
  hidden(pallet: Pallet): boolean {
    return pallet.code === 'hidden';
  }
}

class Box {
  constructor(readonly top: unknown) {}
}

/** Has the fields of a crate, but not its class. */
class Row {
  readonly id = 'hidden';
  readonly state = 'hidden';
}

/** Shows what it holds only by its `toJSON`. */
class Quiet {
  readonly #held: unknown;

  constructor(held: unknown) {
    this.#held = held;
  }

  toJSON(): unknown {
    return this.#held;
  }
}

/** A DTO that writes itself. */
class CrateView {
  @Field('string')
  id!: string;
  @Field('string')
  state!: string;

  toJSON(): unknown {
    return { id: this.id };
  }
}

class Money {
  constructor(
    readonly amount: number,
    readonly currency: string,
  ) {}
}

/** Like the classes of `decimal.js` and `bson`: own values that are not what leaves. */
class Decimal {
  readonly d = [1, 5];
  readonly e = 0;
  constructor(private readonly _text: string) {}

  toJSON(): string {
    return this._text;
  }
}

class ObjectId {
  readonly id = new Uint8Array(12);
  constructor(private readonly _hex: string) {}

  toJSON(): string {
    return this._hex;
  }
}

class PricedCrate {
  @Field('string')
  id!: string;
  @Field('string | undefined')
  note?: string;
  @Field('number')
  @CanView({ role: ['buyer'] })
  cost!: number;
}

@Policy(PricedCrate)
class PricedCratePolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}

/** Names one key more than a crate. */
class LoadedCrate extends Crate {
  @Field('unknown')
  load?: unknown;
}

/** Sends also what it does not name. */
@AllowExtraProperties()
class OpenCrate {
  @Field('string')
  id!: string;
  @Field('string')
  state!: string;
}

@Policy(OpenCrate)
class OpenCratePolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}

/** A record with `items` of its own: no page of crates. */
class Load {
  @Field('string')
  code!: string;
  @Field(arrayType(toNode(Crate)))
  items!: Crate[];
  @Field('unknown')
  inside?: unknown;
}

@Policy(Load)
class LoadPolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}

@Dto({ params: ['T'] })
class CratePage<T> {
  @Field('T[]')
  items!: T[];
  @Field('unknown')
  pagination: unknown;
  @Field('unknown')
  first?: unknown;
}

/** What the routes `shared`, `named`, `priced` and the typed ones answer. */
let shared: unknown;

const SEEN = { id: 'seen', state: 'open' };
const HIDDEN = { id: 'hidden', state: 'hidden' };
const CRATES = [SEEN, HIDDEN];

/** The source of a stream; whether it was closed. */
class CrateSource implements AsyncIterable<unknown> {
  isClosed = false;
  private _at = 0;

  constructor(private readonly _items: readonly unknown[]) {}

  [Symbol.asyncIterator](): AsyncIterator<unknown> {
    return {
      next: () => {
        const value = this._items[this._at++];
        return Promise.resolve(
          value === undefined ? { done: true as const, value: undefined } : { done: false, value },
        );
      },
      return: () => {
        this.isClosed = true;
        return Promise.resolve({ done: true as const, value: undefined });
      },
    };
  }
}

let source = new CrateSource([]);
let readable = Readable.from([]);

/** The stream as `@Authorize` answers it, before the engine wraps it. */
let checked: AsyncIterable<unknown> | undefined;
const watchDef = defineInterceptor({
  fqn: 'leyyo.security.test.WatchStream',
  contexts: ['http'],
  callback: async (_ctx: HandlerContext, _options: undefined, call: () => Promise<unknown>) => {
    const result = await call();
    checked = result as AsyncIterable<unknown>;
    return result;
  },
});
const WatchStream = watchDef.factory(() => watchDef.decorate());

@Api()
@Authenticate()
@LoadSubject()
class CrateApi {
  @Get('/edges')
  @Authorize('read', { record: Crate })
  @Output('object')
  edges(): object {
    return { items: CRATES.map((crate) => ({ crate })), pagination: {} };
  }

  @Get('/wrapped')
  @Authorize('read', { record: Crate })
  @Output('object[]')
  wrapped(): object[] {
    return CRATES.map((crate) => ({ crate }));
  }

  @Get('/grouped')
  @Authorize('read', { record: Crate })
  @Output('any')
  grouped(): unknown {
    return [CRATES];
  }

  @Get('/set-of-wrapped')
  @Authorize('read', { record: Crate })
  @Output('any')
  setOfWrapped(): unknown {
    return new Set(CRATES.map((crate) => ({ crate })));
  }

  @Get('/iterable')
  @Authorize('read', { record: Crate })
  @Output('any')
  iterable(): unknown {
    return CRATES.values();
  }

  @Get('/mixed')
  @Authorize('read', { record: Crate })
  @Output('object')
  mixed(): object {
    return { state: 'ok', data: { items: CRATES } };
  }

  @Get('/deep')
  @Authorize('read', { record: Crate })
  @Output('object')
  deep(): object {
    return { state: 'ok', data: { page: { rows: new Set(CRATES) } } };
  }

  @Get('/shared')
  @Authorize('read', { record: Crate })
  @Output('any')
  shared(): unknown {
    return shared;
  }

  @Get('/named')
  @Authorize('read', { record: Crate, others: ['pallet'] })
  @Output('any')
  named(): unknown {
    return shared;
  }

  @Get('/priced')
  @Authorize('read', { record: PricedCrate })
  @Output('any')
  priced(): unknown {
    return shared;
  }

  @Get('/untold')
  @Authorize('read')
  @Output('any')
  untold(): unknown {
    return shared;
  }

  @Get('/typed')
  @Authorize('read', { record: Crate })
  @Output(Crate)
  typed(): unknown {
    return shared;
  }

  @Get('/typed-alone')
  @Authorize('read')
  @Output(unionType(toNode(Crate), refType('undefined')))
  typedAlone(): unknown {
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
  @Output(generic(CratePage, Crate))
  typedPage(): unknown {
    return shared;
  }

  @Get('/typed-loaded')
  @Authorize('read', { record: Crate })
  @Output(LoadedCrate)
  typedLoaded(): unknown {
    return shared;
  }

  @Get('/typed-load')
  @Authorize('read')
  @Output(Load)
  typedLoad(): unknown {
    return shared;
  }

  @Get('/typed-other')
  @Authorize('read', { record: Crate })
  @Output(Load)
  typedOther(): unknown {
    return shared;
  }

  @Get('/typed-open')
  @Authorize('read')
  @Output(OpenCrate)
  typedOpen(): unknown {
    return shared;
  }

  @Get('/typed-open-page')
  @Authorize('read')
  @Output(generic(CratePage, OpenCrate))
  typedOpenPage(): unknown {
    return shared;
  }

  @Get('/instance')
  @Authorize('read', { record: Crate })
  @Output('object')
  instance(): object {
    return { state: 'ok', crate: Object.assign(new Crate(), HIDDEN) };
  }

  @Get('/set')
  @Authorize('read', { record: Crate })
  @Output('any')
  set(): unknown {
    return new Set(CRATES);
  }

  @Get('/map')
  @Authorize('read', { record: Crate })
  @Output('any')
  map(): unknown {
    return new Map(CRATES.map((c) => [c.id, c]));
  }

  @Get('/map-denied')
  @Authorize('read', { record: Crate, list: 'deny' })
  @Output('any')
  mapDenied(): unknown {
    return new Map(CRATES.map((c) => [c.id, c]));
  }

  @Get('/plain')
  @Authorize('read', { record: Crate })
  @Output('object')
  plain(): object {
    return { state: 'ok', crate: HIDDEN };
  }

  @Get('/plain-listed')
  @Authorize('read', { record: Crate })
  @Output('object')
  plainListed(): object {
    return { items: [{ state: 'ok', crate: HIDDEN }], pagination: {} };
  }

  @Get('/first')
  @Authorize('read', { record: Crate })
  @Output('object')
  first(): object {
    return { items: [SEEN], pagination: {}, first: HIDDEN };
  }

  @Get('/others')
  @Authorize('read', { record: Crate })
  @Output('object')
  others(): object {
    return { items: [SEEN], pagination: {}, others: [HIDDEN] };
  }

  @Get('/first-instance')
  @Authorize('read')
  @Output('object')
  firstInstance(): object {
    const [seen, hidden] = CRATES.map((c) => Object.assign(new Crate(), c));
    return { items: [seen], pagination: {}, first: hidden };
  }

  @Get('/page')
  @Authorize('read', { record: Crate })
  @Output('object')
  page(): object {
    return { items: CRATES, pagination: {}, took: 3, facets: [{ value: 'open', count: 1 }] };
  }

  @Get('/node-stream')
  @WatchStream()
  @Authorize('read', { record: Crate })
  @Output(Crate)
  nodeStream(): AsyncIterable<unknown> {
    return readable;
  }

  @Get('/one')
  @Authorize('read', { record: Crate })
  @Output('object')
  one(): object {
    return { ...SEEN, labels: ['a'], links: { self: '/one', tags: ['x'] } };
  }

  @Get('/stream')
  @Authorize('read', { record: Crate })
  @Output(Crate)
  stream(): AsyncIterable<unknown> {
    return source;
  }

  @Get('/generated')
  @Authorize('read')
  @Output(Crate)
  async *generated(): AsyncGenerator {
    yield* CRATES;
    await Promise.resolve();
  }

  @Get('/stream-denied')
  @Authorize('read', { record: Crate, list: 'deny' })
  @Output(Crate)
  streamDenied(): AsyncIterable<unknown> {
    return source;
  }
}

attachSecurity({
  authenticate: () => true,
  loadSubject: () => Promise.resolve({ userId: 'ada' }),
});

async function run(member: string) {
  // Using the class keeps its registration: nothing else names a policy.
  assert.equal(CratePolicy.name, 'CratePolicy');
  assert.equal(PricedCratePolicy.name, 'PricedCratePolicy');
  assert.equal(PalletPolicy.name, 'PalletPolicy');
  assert.equal(OpenCratePolicy.name, 'OpenCratePolicy');
  assert.equal(LoadPolicy.name, 'LoadPolicy');
  return invokeHandler(CrateApi, member, {});
}

/** The answer of a handler that streams, and the reading of all of its items. */
async function streamOf(member: string): Promise<AsyncIterable<unknown>> {
  const answer = await run(member);
  assert.ok(answer.ok);
  const { stream } = answer as { readonly stream?: AsyncIterable<unknown> };
  assert.ok(stream !== undefined);
  return stream;
}

async function read(stream: AsyncIterable<unknown>): Promise<unknown[]> {
  const items: unknown[] = [];
  for await (const item of stream) {
    items.push(item);
  }
  return items;
}

describe('@Authorize and the shapes of an answer', () => {
  test('[security-t315] an element, a value or a list inside that is no record is refused, not sent unchecked', async () => {
    for (const member of [
      'edges',
      'wrapped',
      'grouped',
      'setOfWrapped',
      'iterable',
      'mixed',
      'deep',
      'instance',
    ]) {
      const answer = await run(member);
      assert.ok(!answer.ok, member);
      testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' })(answer.error);
    }
    testMatch.like(await run('one'), { ok: true });
  });

  test('[security-t323] a plain record beside or inside another one is refused, in every key of a list answer too', async () => {
    for (const member of ['plain', 'plainListed', 'first', 'others', 'firstInstance']) {
      const answer = await run(member);
      assert.ok(!answer.ok, member);
      testMatch.error({
        code: 'leyyo.security.policy.unknown-wrapper',
        params: { fix: testMatch.text(/leave @Authorize out/) },
      })(answer.error);
    }
    testMatch.like(await run('page'), {
      ok: true,
      body: { items: [SEEN], took: 3, facets: [{ value: 'open', count: 1 }] },
    });
  });

  test('[security-t326] an object that only shares a field name with the record is none', async () => {
    const page = { items: [SEEN], pagination: {} };
    for (const answer of [
      { ...SEEN, owner: { id: 'u1', name: 'Ada' } },
      [{ ...SEEN, owner: { id: 'u1', name: 'Ada' } }],
      { ...page, items: [{ ...SEEN, owner: { id: 'u1' } }] },
      { ...SEEN, address: { city: 'Izmir', state: 'TR' } },
      { ...SEEN, lines: [{ sku: 'a' }], at: new Date(0), tags: new Set(['a']) },
      { ...page, facets: [{ id: 'open', count: 1 }] },
      { ...page, owner: { id: 'u1' } },
    ]) {
      shared = answer;
      testMatch.like(await run('shared'), { ok: true });
    }
    for (const answer of [
      { ...SEEN, pallet: { top: [HIDDEN] } },
      { ...SEEN, pallet: new Map([['top', HIDDEN]]) },
      { ...page, pallet: new Set([HIDDEN]) },
    ]) {
      shared = answer;
      testMatch.like(await run('shared'), { ok: false });
    }
    // One field that a rule can hide is enough.
    const crate = { id: 'seen', cost: 1 };
    shared = { ...crate, twin: { id: 'other', note: 'x' } };
    testMatch.like(await run('priced'), { ok: true });
    shared = { ...crate, twin: { cost: 5 } };
    testMatch.like(await run('priced'), { ok: false });
  });

  test('[security-t327] a key named in others holds no record, but never an instance of the class', async () => {
    for (const answer of [
      { ...SEEN, pallet: HIDDEN },
      { items: [SEEN], pagination: {}, pallet: [HIDDEN] },
    ]) {
      shared = answer;
      testMatch.like(await run('named'), { ok: true });
      const refused = await run('shared');
      assert.ok(!refused.ok);
      testMatch.error({
        params: {
          fix: testMatch.text(/others: \['owner'\].*the policies check the records in a field/),
        },
      })(refused.error);
    }
    for (const answer of [
      { ...SEEN, pallet: { top: Object.assign(new Crate(), HIDDEN) } },
      { ...SEEN, crate: HIDDEN },
    ]) {
      shared = answer;
      testMatch.like(await run('named'), { ok: false });
    }
  });

  test('[security-t339] a record inside any object, or in what a toJSON answers, is refused', async () => {
    const crate = Object.assign(new Crate(), HIDDEN);
    const pallet = Object.assign(new Pallet(), { code: 'hidden' });
    const page = { items: [SEEN], pagination: {} };
    const self = { ...HIDDEN, toJSON: () => self };
    for (const inside of [
      new Box(HIDDEN),
      new Box(crate),
      new Row(),
      [new Row()],
      new Quiet(HIDDEN),
      new Box(new Quiet([HIDDEN])),
      // Sent by its own fields when the output is no `object`.
      Object.assign(new Quiet('x'), { held: crate }),
      Object.assign(new Quiet('x'), HIDDEN),
      { toJSON: () => HIDDEN },
      self,
      pallet,
      [pallet],
      new Box(pallet),
    ]) {
      for (const answer of [{ ...SEEN, inside }, [{ ...SEEN, inside }], { ...page, inside }]) {
        shared = answer;
        const refused = await run('shared');
        assert.ok(!refused.ok, JSON.stringify(answer));
        testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' })(refused.error);
      }
    }
    shared = pallet;
    testMatch.like(await run('shared'), { ok: false });
    // Named keys: never an instance, however it is wrapped, nor what is too deep to read.
    const deep = Array.from({ length: 10 }).reduce<unknown>((inner) => ({ inner }), crate);
    for (const wrapped of [new Box(crate), new Quiet(crate), pallet, deep]) {
      shared = { ...SEEN, pallet: wrapped };
      testMatch.like(await run('named'), { ok: false });
    }
    shared = { ...SEEN, pallet: new Box(HIDDEN) };
    testMatch.like(await run('named'), { ok: true });
  });

  test('[security-t340] an answer that is written by its toJSON is checked as what it writes', async () => {
    shared = new Quiet(HIDDEN);
    testMatch.like(await run('shared'), { ok: false, status: 403 });
    shared = [new Quiet(SEEN), new Quiet(HIDDEN)];
    testMatch.like(await run('shared'), { ok: true, body: [SEEN] });
    shared = new Quiet({ items: [new Quiet(HIDDEN), SEEN], pagination: {} });
    testMatch.like(await run('shared'), { ok: true, body: { items: [SEEN] } });
    shared = new Map([['a', new Quiet(HIDDEN)]]);
    testMatch.like(await run('shared'), { ok: true, body: {} });
    // Asked once, so what was checked is what is sent.
    const answers = [SEEN, HIDDEN];
    shared = { toJSON: () => answers.shift() };
    testMatch.like(await run('shared'), { ok: true, body: SEEN });
    // Its fields and pipes need the instance.
    shared = Object.assign(new CrateView(), SEEN);
    const refused = await run('shared');
    assert.ok(!refused.ok);
    testMatch.error({ params: { fix: testMatch.text(/Leave toJSON out/) } })(refused.error);
  });

  test('[security-t341] a value of a class that is no record passes', async () => {
    // Not in every Node.js this runs on.
    const temporal = Reflect.get(globalThis, 'Temporal') as
      { readonly PlainDate: { from(text: string): object } } | undefined;
    for (const value of [
      new Money(12, 'TRY'),
      new Decimal('1.5'),
      new ObjectId('65f0'),
      new Quiet({ amount: 12, currency: 'TRY' }),
      new Date(0),
      new Date(Number.NaN),
      new URL('https://leyyo.dev/x?id=1'),
      ...(temporal === undefined ? [] : [temporal.PlainDate.from('2026-12-25')]),
      new Uint8Array([1, 2]),
      Buffer.from('ab'),
      /id/,
    ]) {
      for (const answer of [
        { ...SEEN, value },
        { ...SEEN, values: [{ id: 'l1', value }] },
        { items: [SEEN], pagination: {}, value },
      ]) {
        shared = answer;
        testMatch.like(await run('shared'), { ok: true });
      }
    }
  });

  test('[security-t342] an instance of the record class is searched under the keys it does not name', async () => {
    const seen = (more: object): object => Object.assign(new Crate(), SEEN, more);
    const crate = Object.assign(new Crate(), HIDDEN);
    const pallet = Object.assign(new Pallet(), { code: 'hidden' });
    for (const route of ['shared', 'untold']) {
      for (const inside of [crate, { ...HIDDEN }, [crate], { top: crate }, pallet]) {
        for (const answer of [
          seen({ inside }),
          [seen({ inside })],
          { items: [seen({ inside })], pagination: {} },
        ]) {
          shared = answer;
          const refused = await run(route);
          assert.ok(!refused.ok);
          testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' })(refused.error);
        }
      }
      shared = seen({ owner: { id: 'o1', name: 'Ada' }, at: new Date(0) });
      testMatch.like(await run(route), { ok: true });
      // A key its own class names is checked with the record, not refused as a wrapper.
      shared = Object.assign(new LoadedCrate(), SEEN, { load: HIDDEN });
      testMatch.like(await run(route), { ok: false, status: 403 });
      shared = Object.assign(new LoadedCrate(), SEEN, { load: SEEN });
      testMatch.like(await run(route), { ok: true });
    }
    shared = seen({ pallet: HIDDEN });
    testMatch.like(await run('named'), { ok: true });
  });

  test('[security-t343] a record in the pagination of a list is refused', async () => {
    for (const pagination of [
      { first: HIDDEN },
      { first: Object.assign(new Crate(), HIDDEN) },
      { limit: 1, toJSON: () => ({ first: HIDDEN }) },
    ]) {
      shared = { items: [SEEN], pagination };
      const refused = await run('shared');
      assert.ok(!refused.ok);
      testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' })(refused.error);
    }
    shared = { items: [SEEN], pagination: { limit: 1, offset: 0, total: 2, more: true } };
    testMatch.like(await run('shared'), { ok: true });
  });

  test('[security-t344] a function with a toJSON is read by its answer', async () => {
    const writes = (value: unknown): unknown => Object.assign(() => 1, { toJSON: () => value });
    for (const answer of [
      { ...SEEN, inside: writes(HIDDEN) },
      { items: [SEEN], pagination: {}, inside: writes([HIDDEN]) },
      { items: [SEEN], pagination: writes({ first: HIDDEN }) },
      writes(HIDDEN),
      [writes(HIDDEN)],
    ]) {
      shared = answer;
      const result = await run('shared');
      assert.doesNotMatch(JSON.stringify({ result }), /"hidden"/);
    }
    shared = { ...SEEN, inside: writes(HIDDEN) };
    testMatch.like(await run('shared'), { ok: false });
    shared = { ...SEEN, inside: writes('x'), plain: () => HIDDEN };
    testMatch.like(await run('shared'), { ok: true });
    shared = writes(SEEN);
    testMatch.like(await run('shared'), { ok: true, body: SEEN });
  });

  test('[security-t345] an output of the record class itself drops what the class does not name', async () => {
    const crate = Object.assign(new Crate(), HIDDEN);
    const pallet = Object.assign(new Pallet(), { code: 'hidden' });
    for (const inside of [crate, HIDDEN, [HIDDEN], pallet]) {
      for (const row of [
        { ...SEEN, inside },
        Object.assign(new Crate(), SEEN, { inside }),
        Object.assign(new LoadedCrate(), SEEN, { inside, load: HIDDEN }),
      ]) {
        for (const [route, answer, body] of [
          ['typed', row, SEEN],
          ['typedAlone', row, SEEN],
          ['typedList', [row], [SEEN]],
          ['typedPage', { items: [row], pagination: {} }, { items: [SEEN], pagination: {} }],
        ] as const) {
          shared = answer;
          const sent = await run(route);
          assert.ok(sent.ok, route);
          assert.equal(JSON.stringify(sent.body), JSON.stringify(body));
        }
      }
    }
    // A record with items of its own is no page.
    shared = { code: 'l1', items: [SEEN], extra: crate };
    const load = await run('typedLoad');
    assert.ok(load.ok);
    assert.equal(JSON.stringify(load.body), JSON.stringify({ code: 'l1', items: [SEEN] }));
    // The record itself is still checked, and a wrapper is still none.
    shared = HIDDEN;
    testMatch.like(await run('typed'), { ok: false, status: 403 });
    shared = { inside: crate };
    testMatch.like(await run('typed'), { ok: false, status: 500 });
  });

  test('[security-t346] any other output type is searched, whatever it drops', async () => {
    const inside = Object.assign(new Crate(), HIDDEN);
    const open = { ...SEEN, inside: Object.assign(new OpenCrate(), HIDDEN) };
    for (const [route, answer] of [
      ['typedLoaded', { ...SEEN, load: inside }],
      ['typedLoaded', { ...SEEN, inside }],
      ['typedOther', { ...SEEN, code: 'l1', items: [SEEN], inside }],
      ['typedOpen', open],
      ['typedOpen', Object.assign(new OpenCrate(), open)],
      ['typedOpenPage', { items: [open], pagination: {} }],
      ['typedPage', { items: [SEEN], pagination: {}, first: inside }],
      ['typedPage', { items: [SEEN], pagination: { first: inside } }],
    ] as const) {
      shared = answer;
      const refused = await run(route);
      assert.ok(!refused.ok, route);
      testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' })(refused.error);
    }
  });

  test('[security-t324] a Node stream nobody read is closed when the reader leaves', async () => {
    readable = Readable.from(CRATES);
    await streamOf('nodeStream');
    await checked?.[Symbol.asyncIterator]().return?.();
    assert.equal(readable.destroyed, true);
    readable = Readable.from(CRATES);
    testMatch.like(await read(await streamOf('nodeStream')), [{ id: 'seen' }]);
  });

  test('[security-t316] the records of a Set and a Map are checked like those of a list', async () => {
    const set = await run('set');
    assert.ok(set.ok);
    testMatch.same([...(set.body as Iterable<unknown>)], [SEEN]);
    const map = await run('map');
    assert.ok(map.ok);
    testMatch.like(map.body, { seen: SEEN });
    assert.equal(JSON.stringify(map.body).includes('hidden'), false);
    testMatch.like(await run('mapDenied'), { ok: false, status: 403 });
  });

  test('[security-t317] every record of a stream is checked before it is sent', async () => {
    source = new CrateSource(CRATES);
    testMatch.like(await read(await streamOf('stream')), [{ id: 'seen' }]);
    testMatch.like(await read(await streamOf('generated')), [{ id: 'seen' }]);
    source = new CrateSource(CRATES);
    await assert.rejects(read(await streamOf('streamDenied')), PolicyDeniedError);
    source = new CrateSource([{ crate: HIDDEN }]);
    await assert.rejects(
      read(await streamOf('stream')),
      testMatch.error({ code: 'leyyo.security.policy.unknown-wrapper' }),
    );
    // A reader that leaves closes the source.
    source = new CrateSource([SEEN, SEEN]);
    for await (const item of await streamOf('stream')) {
      testMatch.like(item, { id: 'seen' });
      break;
    }
    assert.equal(source.isClosed, true);
  });
});
