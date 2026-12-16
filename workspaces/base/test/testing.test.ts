import { afterEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  CALL_REQUEST,
  HandlerContext,
  PERMISSIONS,
  provider,
  registry,
  ROLES,
  UnauthorizedError,
} from '@leyyo/core';
import {
  Authenticate,
  CredentialsInvalidError,
  LoadPermissions,
  LoadSubject,
  SUBJECT,
} from '@leyyo/security';
import { TestSecurityProvider, type TestIdentity } from '@leyyo/security/testing';

class Probe {
  probe(): string {
    return 'probe';
  }
}

afterEach(() => {
  provider.$testClear('security');
  vi.unstubAllEnvs();
});

/** Runs Authenticate, LoadPermissions and LoadSubject on a call with these headers. */
async function call(headers: Record<string, string>) {
  return asl.run('http', async () => {
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, { query: {}, headers });
    const ok = await registry
      .get(Authenticate)
      .invoke(ctx, ['test'])
      .catch((e: unknown) => {
        if (e instanceof UnauthorizedError && e.constructor === UnauthorizedError) {
          return false;
        }
        throw e;
      });
    if (!ok) {
      return { ok };
    }
    const loaded = await registry.get(LoadPermissions).invoke(ctx, undefined);
    const subject = await registry.get(LoadSubject).invoke(ctx, undefined);
    return {
      ok,
      loaded,
      subject,
      claims: ctx.find(AUTH_CLAIMS),
      permissions: ctx.find(PERMISSIONS),
      roles: ctx.find(ROLES),
      policySubject: ctx.find(SUBJECT),
    };
  });
}

describe('test security provider', () => {
  test('[security-t246] takes the identity of a call from its Test header: claims, grants and subject', async () => {
    TestSecurityProvider.create().attach();
    const identity: TestIdentity = {
      sub: 'u1',
      claims: { tenant: 't1' },
      permissions: ['orders:read'],
      roles: ['analyst'],
      subject: { userId: 'u1' },
    };
    const result = await call(TestSecurityProvider.header(identity));
    testMatch.same(result, {
      ok: true,
      loaded: true,
      subject: true,
      claims: { tenant: 't1', sub: 'u1' },
      permissions: ['orders:read'],
      roles: ['analyst'],
      policySubject: { userId: 'u1' },
    });
    // Without a credential and without a default identity: 401.
    testMatch.same(await call({}), { ok: false });
    // A credential that is not an identity is refused, never passed over.
    await assert.rejects(
      call({ authorization: 'Test bm90IGpzb24' }),
      (e: unknown) => e instanceof CredentialsInvalidError,
    );
  });

  test('[security-t247] gives the identity of .test() to a call without a credential; no subject is 403', async () => {
    TestSecurityProvider.create()
      .test({ identity: { sub: 'fixed', permissions: ['reports:list'] } })
      .attach();
    const result = await call({});
    testMatch.like(result, {
      ok: true,
      loaded: true,
      subject: false,
      claims: { sub: 'fixed' },
      permissions: ['reports:list'],
      roles: [],
    });
    // The header still wins.
    testMatch.like(await call(TestSecurityProvider.header({ sub: 'other' })), {
      claims: { sub: 'other' },
      permissions: [],
    });
  });

  test('[security-t248] refuses to attach in production, staging and where no environment is stated', () => {
    for (const environment of ['production', 'staging', '']) {
      vi.stubEnv('DEPLOY_ENV', environment);
      vi.stubEnv('NODE_ENV', environment);
      assert.throws(
        () => TestSecurityProvider.create().attach(),
        testMatch.error({ code: 'leyyo.security.test-provider-outside-tests' }),
      );
    }
    vi.stubEnv('DEPLOY_ENV', 'development');
    assert.equal(TestSecurityProvider.create().attach().tech, 'test');
  });
});
