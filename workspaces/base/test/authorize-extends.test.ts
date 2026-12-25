import { afterAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  Field,
  Fqn,
  Infer,
  Output,
  packageAssets,
  typeRecords,
  type DeveloperError,
  type TypeRecord,
} from '@leyyo/core';
import {
  Allow,
  Authenticate,
  Authorize,
  LoadSubject,
  Policy,
  policy,
  PolicyDeniedError,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

// Records of `types.json` that extend a record class with a policy: no prototype tells it.

const FIELDS = {
  id: { type: 'string' },
  name: { type: 'string' },
  note: { type: 'string | undefined' },
};
const EXTRA = { extra: { type: 'string | undefined' } };

/** The records that extend one with a policy: `IOwner` an interface, `Owner` an `@Infer` class. */
const CHILDREN: Readonly<Record<string, TypeRecord>> = {
  PlainI: { extends: ['derive.IOwner'], fields: EXTRA },
  PartialI: { extends: ['Partial<derive.IOwner>'] },
  OmitI: { extends: ["Omit<derive.IOwner, 'note'>"], fields: EXTRA },
  AliasI: { extends: ['derive.Slim'] },
  DeepI: { extends: ['derive.PlainI'] },
  PlainC: { extends: ['derive.Owner'] },
  OmitC: { extends: ["Omit<derive.Owner, 'note'>"] },
  InferC: { extends: ["Omit<derive.Owner, 'note'>"] },
  SecondOf: { extends: ['derive.Free', 'derive.IOwner'] },
  CircleA: { extends: ['derive.CircleB', 'derive.IOwner'] },
};

const fieldsOfChildren = Object.fromEntries(
  Object.keys(CHILDREN).flatMap((name) => [
    [name, { type: `derive.${name} | undefined` }],
    [`${name}s`, { type: `derive.${name}[] | undefined` }],
  ]),
);

const RECORDS: Readonly<Record<string, TypeRecord>> = {
  'derive.IOwner': { fields: FIELDS },
  'derive.Owner': { fields: FIELDS },
  'derive.Badge': { fields: { code: { type: 'string' } } },
  'derive.Free': { fields: { free: { type: 'string | undefined' } } },
  'derive.Slim': { alias: "Omit<derive.IOwner, 'note'>" },
  'derive.CircleB': { extends: ['derive.CircleA'] },
  ...Object.fromEntries(Object.entries(CHILDREN).map(([name, r]) => [`derive.${name}`, r])),
  'derive.Both': { extends: ['derive.IOwner', 'derive.Badge'] },
  'derive.Brief': { extends: ["Pick<derive.IOwner, 'id'>"] },
  'derive.Own': { extends: ['derive.IOwner'] },
  'derive.FreeChild': { extends: ['derive.Free'], fields: { id: { type: 'string' } } },
  'derive.Lost': { extends: ['derive.Gone'], fields: { id: { type: 'string' } } },
  'derive.Crate': {
    fields: {
      id: { type: 'string' },
      ...fieldsOfChildren,
      parent: { type: 'derive.Crate | undefined' },
      both: { type: 'derive.Both | undefined' },
      brief: { type: 'derive.Brief | undefined' },
      own: { type: 'derive.Own | undefined' },
      freeChild: { type: 'derive.FreeChild | undefined' },
      lost: { type: 'derive.Lost | undefined' },
    },
  },
};

const dir = mkdtempSync(join(tmpdir(), 'leyyo-security-derive-'));
mkdirSync(join(dir, 'leyyo'), { recursive: true });
writeFileSync(
  join(dir, 'leyyo', 'types.json'),
  JSON.stringify({ version: 1, package: { name: 'app' }, packages: {}, types: RECORDS }),
);
packageAssets.useAppDir(dir);
typeRecords.$testReset();

afterAll(() => {
  packageAssets.$testReset();
  typeRecords.$testReset();
  rmSync(dir, { recursive: true, force: true });
});

@Infer()
@Fqn('derive.Owner')
class Owner {}

@Infer()
@Fqn('derive.InferC')
class InferC {}

/** A class whose field names a type nothing defines: `types.json` is missing or stale. */
@Fqn('derive.Stale')
class Stale {
  @Field('string')
  id!: string;
  @Field('derive.Vanished | undefined')
  owner?: unknown;
}

interface Row {
  readonly id: string;
  readonly name?: string;
}

const isShown = (row: Row): boolean => row.name !== 'hidden';

@Policy('derive.Crate')
class CratePolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}
@Policy('derive.IOwner')
class InterfacePolicy {
  @Allow('read')
  shown(row: Row): boolean {
    return isShown(row);
  }
}
@Policy(Owner)
class OwnerPolicy {
  @Allow('read')
  shown(row: Row): boolean {
    return isShown(row);
  }
}
@Policy('derive.Badge')
class BadgePolicy {
  @Allow('read')
  shown(row: { readonly code: string }): boolean {
    return row.code !== 'secret';
  }
}
@Policy('derive.Own')
class OwnPolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}
@Policy(Stale)
class StalePolicy {
  @Allow('read')
  any(): boolean {
    return true;
  }
}

let shared: unknown;

const { Api, Get } = httpFixture('authorize-extends');

@Api()
@Authenticate()
@LoadSubject()
class CrateApi {
  @Get('/open')
  @Authorize('read', { record: 'derive.Crate' })
  @Output('any')
  open(): unknown {
    return shared;
  }

  @Get('/typed')
  @Authorize('read')
  @Output('derive.Crate')
  typed(): unknown {
    return shared;
  }

  @Get('/stale')
  @Authorize('read', { record: Stale })
  @Output('any')
  stale(): unknown {
    return shared;
  }

  @Get('/child')
  @Authorize('read')
  @Output('derive.PlainI')
  child(): unknown {
    return shared;
  }

  @Get('/children')
  @Authorize('read', { record: 'derive.PlainI' })
  @Output('any')
  children(): unknown {
    return shared;
  }
}

attachSecurity({
  authenticate: () => true,
  loadSubject: () => ({ userId: 'ada' }),
});

async function run(member: string, answer: unknown) {
  // Using the classes keeps their registration: nothing else names a policy.
  const policies = [CratePolicy, InterfacePolicy, OwnerPolicy, BadgePolicy, OwnPolicy, StalePolicy];
  assert.equal(policies.length, 6);
  shared = answer;
  return invokeHandler(CrateApi, member, {});
}

async function sent(member: string, answer: unknown): Promise<unknown> {
  const result = await run(member, answer);
  if (!result.ok) {
    throw result.error;
  }
  return JSON.parse(JSON.stringify(result.body));
}

async function refused(member: string, answer: unknown): Promise<void> {
  const result = await run(member, answer);
  assert.ok(!result.ok, JSON.stringify(answer));
  assert.ok(result.error instanceof PolicyDeniedError, String(result.error));
}

async function mistake(member: string, answer: unknown): Promise<string | undefined> {
  const result = await run(member, answer);
  assert.ok(!result.ok);
  assert.equal(result.status, 500);
  return (result.error as DeveloperError).code;
}

const ADA = { id: 'o1', name: 'Ada' };
const HIDDEN = { id: 'secret-id', name: 'hidden' };

describe('@Authorize and records of types.json that extend one with a policy', () => {
  test('[security-t373] a record is decided by the policy of the type its record extends', async () => {
    for (const name of Object.keys(CHILDREN)) {
      for (const route of ['open', 'typed']) {
        await refused(route, { id: 'c', [name]: HIDDEN });
        // An older core cannot cast to a record that extends a utility type.
        if (route === 'typed' && !['PlainI', 'DeepI', 'PlainC'].includes(name)) {
          continue;
        }
        assert.deepEqual(await sent(route, { id: 'c', [name]: ADA }), { id: 'c', [name]: ADA });
        assert.deepEqual(await sent(route, { id: 'c', [`${name}s`]: [HIDDEN, ADA] }), {
          id: 'c',
          [`${name}s`]: [ADA],
        });
      }
    }
    await refused('open', { id: 'c', InferC: Object.assign(new InferC(), HIDDEN) });
  });

  test('[security-t374] every parent with a policy is asked, a policy of its own wins, and a parent without one passes', async () => {
    for (const both of [
      { ...ADA, code: 'secret' },
      { ...HIDDEN, code: 'x' },
    ]) {
      await refused('open', { id: 'c', both });
    }
    const good = { id: 'c', both: { ...ADA, code: 'x' } };
    assert.deepEqual(await sent('open', good), good);
    assert.deepEqual(await sent('open', { id: 'c', own: HIDDEN }), { id: 'c', own: HIDDEN });
    const free = { id: 'c', freeChild: { id: 'f', free: 'x' } };
    assert.deepEqual(await sent('open', free), free);
    // The field its rule reads is left out of the type, and the row does not hold it.
    await refused('open', { id: 'c', brief: { id: 'o1' } });
    assert.deepEqual(await sent('open', { id: 'c', brief: ADA }), { id: 'c', brief: ADA });
  });

  test('[security-t375] a type nothing defines is a developer error, never a silent pass', async () => {
    assert.equal(
      await mistake('open', { id: 'c', lost: { id: 'x' } }),
      'leyyo.security.policy.unknown-type',
    );
    assert.equal(
      await mistake('stale', { id: 'c', owner: HIDDEN }),
      'leyyo.security.policy.unknown-type',
    );
    assert.deepEqual(await sent('stale', { id: 'c' }), { id: 'c' });
  });

  test('[security-t376] a record of the answer itself needs a policy of its own class, or the check fails', async () => {
    for (const row of [ADA, HIDDEN]) {
      assert.equal(await mistake('child', row), 'leyyo.security.policy.missing');
      assert.equal(await mistake('children', [row]), 'leyyo.security.policy.missing');
      for (const ask of [
        () => policy.for('derive.PlainI').can('read', row, { userId: 'ada' }),
        () => policy.for('derive.PlainI').filter('read', [row], { userId: 'ada' }),
        () => policy.authorize('read', Object.assign(new InferC(), row), { userId: 'ada' }),
      ]) {
        await assert.rejects(ask, { code: 'leyyo.security.policy.missing' });
      }
    }
  });

  test(
    '[security-t377] a great many rows that share one changed record are answered',
    { timeout: 30_000 },
    async () => {
      const parent = { id: 'p', PlainIs: [HIDDEN, ADA] };
      const result = await run(
        'open',
        Array.from({ length: 150_000 }, (_, n) => ({ id: String(n), parent })),
      );
      assert.ok(result.ok);
      const rows = result.body as { readonly parent: unknown }[];
      assert.equal(rows.length, 150_000);
      assert.deepEqual(rows[0]?.parent, { id: 'p', PlainIs: [ADA] });
    },
  );
});
