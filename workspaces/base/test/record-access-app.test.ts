import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { pipeline, registry, testResets } from '@leyyo/core';
import { AuthorizeQuery, recordAccess } from '@leyyo/security';
import { attachSecurity } from './support.ts';

// A file of its own: no class here has @AuthorizeQuery, only the app pipeline.
afterEach(async () => {
  pipeline.$testReset();
  await testResets.$testRun();
});

describe('record access for the whole app', () => {
  test('[security-t190] @AuthorizeQuery of the app pipeline needs an applier at start, like one on a class', () => {
    attachSecurity({ recordSubject: () => 'none' });
    pipeline.use(registry.get(AuthorizeQuery), 'see');
    assert.throws(
      () => {
        recordAccess.verify();
      },
      testMatch.error({
        code: 'leyyo.security.record.no-applier',
        params: { where: 'the app pipeline' },
      }),
    );
    recordAccess.useApplier('test');
    recordAccess.verify();
  });
});
