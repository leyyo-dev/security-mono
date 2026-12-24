import { afterEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { randomBytes } from 'node:crypto';
import { provider } from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import { SecurityProvider } from '@leyyo/security';
import { TestSecurityProvider } from '@leyyo/security/testing';
import { jose, JwtSecurityProvider } from '@leyyo/security-jwt';
import { jwtTesting } from '@leyyo/security-jwt/testing';

const SECRET = randomBytes(32).toString('hex');
const TRUST = { issuers: ['https://id.velo.example'], audiences: ['velo-shop'] };

afterEach(() => {
  provider.$testClear('security');
  vi.unstubAllEnvs();
});

describe('jwtTesting', () => {
  test('[security-t295] a token the attached provider accepts, in one line: its secret, first issuer, first audience and typ', async () => {
    const jwt = JwtSecurityProvider.create()
      .jwt({ ...TRUST, secret: SECRET })
      .attach();
    const token = await jwtTesting.token({ roles: ['manager'] });
    const claims = await jwt.verify(token);
    testMatch.like(claims, {
      roles: ['manager'],
      sub: 'test-user',
      iss: 'https://id.velo.example',
      aud: 'velo-shop',
    });
    testMatch.like(jose.decodeProtectedHeader(token), { alg: 'HS256', typ: 'at+jwt' });
    const other = await jwtTesting.token({ sub: 'u-7' }, { audience: 'billing', expiresIn: '1m' });
    testMatch.like(jose.decodeJwt(other), { sub: 'u-7', aud: 'billing' });
  });

  test('[security-t296] refuses without a JWT provider, for a key set, and outside tests', async () => {
    await assert.rejects(
      jwtTesting.token(),
      testMatch.error({ code: 'leyyo.security-jwt.testing.no-provider' }),
    );
    JwtSecurityProvider.create()
      .jwt({ ...TRUST, jwksUrl: 'https://id.velo.example/.well-known/jwks.json' })
      .attach();
    await assert.rejects(
      jwtTesting.token(),
      testMatch.error({ code: 'leyyo.security-jwt.testing.no-secret' }),
    );
    vi.stubEnv('DEPLOY_ENV', 'production');
    vi.stubEnv('NODE_ENV', 'production');
    await assert.rejects(
      jwtTesting.token(),
      testMatch.error({ code: 'leyyo.security-jwt.testing.outside-tests' }),
    );
  });
});

describe('a stand-in for the application provider', () => {
  test("[security-t297] a test provider attached with isStandIn makes the application's attach of its own provider attach nothing", () => {
    const standIn = TestSecurityProvider.create()
      .test({ identity: { sub: 'u-1', roles: ['manager'] }, isStandIn: true })
      .attach();
    const attached = JwtSecurityProvider.create()
      .jwt({ ...TRUST, secret: SECRET })
      .attach();
    assert.equal(attached, standIn);
    assert.equal(provider.get(SecurityProvider), standIn);
  });

  test('[security-t298] without isStandIn the second provider is refused, as in production', () => {
    TestSecurityProvider.create()
      .test({ identity: { roles: ['manager'] } })
      .attach();
    assert.throws(
      () =>
        JwtSecurityProvider.create()
          .jwt({ ...TRUST, secret: SECRET })
          .attach(),
      testMatch.error({ code: 'leyyo.core.provider.already-defined' }),
    );
  });
});
