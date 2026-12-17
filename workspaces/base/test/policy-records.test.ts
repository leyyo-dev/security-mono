// The records a policy names by its FQN must exist at start (security-262).
import { afterAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Fqn, packageAssets, typeRecords } from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import { Policy, policy } from '@leyyo/security';

const dir = mkdtempSync(join(tmpdir(), 'leyyo-security-policy-records-'));

afterAll(() => {
  packageAssets.$testReset();
  typeRecords.$testReset();
  rmSync(dir, { recursive: true, force: true });
});

/** Makes a record of `velo.parts.Bin` the application's `types.json`. */
function useRecords(): void {
  mkdirSync(join(dir, 'leyyo'), { recursive: true });
  writeFileSync(
    join(dir, 'leyyo', 'types.json'),
    JSON.stringify({
      version: 1,
      package: { name: 'app' },
      packages: {},
      types: { 'velo.parts.Bin': { fields: { id: { type: 'number' } } } },
    }),
  );
  packageAssets.useAppDir(dir);
  typeRecords.$testReset();
}

/** A record class of a Velo shop, named by its FQN in its policy. */
@Fqn('velo.parts.Shelf')
class Shelf {
  id!: number;
}

@Policy('velo.parts.Shelf')
class ShelfPolicy {}

/** A policy of an interface DTO known only by its record. */
@Policy('velo.parts.Bin')
class BinPolicy {}

/** A policy whose FQN has a typo: no class and no record. */
@Policy('velo.parts.Shelff')
class TypoPolicy {}

describe('records named by a policy', () => {
  test('[security-t263] a policy naming a class or a record of types.json by its FQN passes the start check', () => {
    useRecords();
    assert.equal(new Shelf().id, undefined);
    policy.verify(undefined, [ShelfPolicy, BinPolicy]);
  });

  test('[security-t264] a policy naming an FQN with no class and no record fails the start check, naming the policy', () => {
    useRecords();
    assert.throws(
      () => {
        policy.verify(undefined, [TypoPolicy]);
      },
      testMatch.error({
        code: 'leyyo.security.policy.unknown-record',
        params: { record: 'velo.parts.Shelff', policy: 'TypoPolicy' },
      }),
    );
    // Without classes every policy of the registry is checked.
    assert.throws(
      () => {
        policy.verify();
      },
      testMatch.error({ code: 'leyyo.security.policy.unknown-record' }),
    );
  });
});
