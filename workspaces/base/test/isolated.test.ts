import { afterEach, beforeEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  AUTH_TOKEN,
  DeveloperError,
  isolated,
  PERMISSIONS,
  provider,
  testResets,
} from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import type { CarriedCaller } from './fixtures-isolated/carried.ts';
import { attachSecurity } from './support.ts';

const carried = isolated.entry<CarriedCaller>(
  'security-test.CarriedCaller',
  new URL('./fixtures-isolated/carried.ts', import.meta.url),
);

beforeEach(() => {
  // Workers of the tests load the TypeScript sources of the packages, as the test process does.
  isolated.$testUseExecArgv(['--conditions=@leyyo/security-mono', '--import', 'tsx']);
});

afterEach(async () => {
  provider.$testClear('security');
  await testResets.$testRun();
});

/** The call as the main thread verified it: a caller of the `jwt` scheme with its grants. */
const asVerified = <T>(fn: () => Promise<T>): Promise<T> =>
  asl.run('http', () => {
    asl.set(AUTH_SCHEME, 'jwt');
    asl.set(AUTH_CLAIMS, { sub: 'u-1' });
    asl.set(AUTH_TOKEN, 'eyJ.secret.token');
    asl.set(PERMISSIONS, ['report:read']);
    return fn();
  });

describe('the security of an isolated worker', { timeout: 60_000 }, () => {
  test('[security-t226] answers the permission checks of the worker from the verified caller, which crosses without its token', async () => {
    attachSecurity({}, { defaultSchemes: [] });
    const seen = await asVerified(() => carried.run('seen', []));
    testMatch.same(seen, {
      isWorker: true,
      scheme: 'jwt',
      claims: { sub: 'u-1' },
      hasToken: false,
      canRead: true,
      canDelete: false,
    });
  });

  test('[security-t227] refuses in the worker an answer the provider of the main thread gives itself', async () => {
    // A provider with an answer of its own: the default could differ from it in the worker.
    attachSecurity({ hasPermission: () => true }, { defaultSchemes: [] });
    const failed = await asVerified(() => carried.run('seen', [])).then(
      () => undefined,
      (e: unknown) => e,
    );
    assert.ok(failed instanceof DeveloperError);
    testMatch.like(failed, {
      code: 'leyyo.security.isolated.answer-on-main',
      params: { answer: 'hasPermission' },
    });
  });
});
