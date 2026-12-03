import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  CALL_REQUEST,
  HandlerContext,
  logger,
  registry,
  UnauthorizedError,
} from '@leyyo/core';
import { caller } from '@leyyo/caller';
import { Authenticate, CredentialsInvalidError, PlainSecurityProvider } from '@leyyo/security';
import { basicAuth, type BasicVerifier } from '@leyyo/security-basic';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const verify: BasicVerifier = (user, password) =>
  user === 'ada' && password === 'p:ss' ? { userId: 'u-ada' } : undefined;

const plain = PlainSecurityProvider.create()
  .security({ schemes: { basic: basicAuth.scheme(verify) } })
  .attach();

function basic(text: string): string {
  return `Basic ${Buffer.from(text).toString('base64')}`;
}

async function authenticate(headers: Record<string, string>) {
  return asl.run('http', async () => {
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, { query: {}, headers });
    // No credential of the schemes is a 401 with their challenges (WWW-Authenticate).
    const ok = await registry
      .get(Authenticate)
      .invoke(ctx, ['basic'])
      .catch((e: unknown) => {
        if (e instanceof UnauthorizedError && e.constructor === UnauthorizedError) {
          return false;
        }
        throw e;
      });
    return {
      ok,
      scheme: ctx.find(AUTH_SCHEME),
      claims: ctx.find(AUTH_CLAIMS),
      userId: caller.userId,
    };
  });
}

describe('the basic scheme', () => {
  test('[security-t133] a right user and password write the user; the password may hold a colon', async () => {
    testMatch.like(await authenticate({ authorization: basic('ada:p:ss') }), {
      ok: true,
      scheme: 'basic',
      claims: { sub: 'u-ada' },
      userId: 'u-ada',
    });
  });

  test('[security-t134] a wrong or malformed credential is a CredentialsInvalidError; none is 401', async () => {
    await assert.rejects(
      authenticate({ authorization: basic('ada:wrong') }),
      CredentialsInvalidError,
    );
    await assert.rejects(
      authenticate({ authorization: basic('no-colon') }),
      CredentialsInvalidError,
    );
    testMatch.like(await authenticate({ authorization: 'Bearer abc' }), { ok: false });
    testMatch.like(await authenticate({}), { ok: false });
  });

  test('[security-t135] the scheme is given to the provider and needs a verifier', () => {
    assert.equal(plain.schemeMap.has('basic'), true);
    assert.throws(
      () => {
        basicAuth.scheme(undefined as unknown as BasicVerifier);
      },
      testMatch.error({ code: 'leyyo.security.basic.no-verifier' }),
    );
  });
  test('[security-t179] the scheme asks with Basic, its realm quoted and UTF-8', () => {
    const basic = basicAuth.scheme(verify);
    assert.equal(basic.challenge?.(), 'Basic realm="api", charset="UTF-8"');
    basicAuth.settings.configure({ realm: 'Velo "shop"' });
    try {
      assert.equal(basic.challenge(), 'Basic realm="Velo \\"shop\\"", charset="UTF-8"');
    } finally {
      basicAuth.settings.$testReset();
    }
  });

  test('[security-t229] the password is never kept or logged, whether it is right or not', async () => {
    const lines = logger.$testCapture();
    try {
      const right = await authenticate({ authorization: basic('ada:p:ss') });
      const refused = await testTool.rejectionOf(
        authenticate({ authorization: basic('ada:wr0ng-secret') }),
      );
      assert.ok(refused instanceof CredentialsInvalidError);
      const kept = JSON.stringify({
        right,
        message: refused.message,
        params: refused.params,
        stack: refused.stack,
        lines,
      });
      for (const secret of ['p:ss', 'wr0ng-secret', basic('ada:p:ss'), basic('ada:wr0ng-secret')]) {
        assert.equal(kept.includes(secret), false, secret);
      }
    } finally {
      logger.$testReset();
    }
  });
});
