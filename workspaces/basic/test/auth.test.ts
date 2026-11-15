import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { asl, AUTH_CLAIMS, AUTH_SCHEME, CALL_REQUEST, HandlerContext, registry } from '@leyyo/core';
import { caller } from '@leyyo/caller';
import { Authenticate, authSchemes, CredentialsInvalidError } from '@leyyo/security';
import { basicAuth, type BasicVerifier } from '@leyyo/security-basic';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const verify: BasicVerifier = (user, password) =>
  user === 'ada' && password === 'p:ss' ? { userId: 'u-ada' } : undefined;

basicAuth.install(verify);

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
    const ok = await registry.get(Authenticate).invoke(ctx, ['basic']);
    return {
      ok,
      scheme: ctx.find(AUTH_SCHEME),
      claims: ctx.find(AUTH_CLAIMS),
      userId: caller.userId,
    };
  });
}

describe('[1.1] the basic scheme', () => {
  test('[1.1.1] a right user and password write the user; the password may hold a colon', async () => {
    testMatch.like(await authenticate({ authorization: basic('ada:p:ss') }), {
      ok: true,
      scheme: 'basic',
      claims: { sub: 'u-ada' },
      userId: 'u-ada',
    });
  });

  test('[1.1.2] a wrong or malformed credential is a CredentialsInvalidError; none is 401', async () => {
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

  test('[1.1.3] the scheme is registered once and needs a verifier', () => {
    assert.equal(authSchemes.has('basic'), true);
    assert.throws(
      () => {
        basicAuth.install(verify);
      },
      testMatch.error({ code: 'leyyo.security.auth.scheme-set' }),
    );
    assert.throws(
      () => {
        basicAuth.install(undefined as unknown as BasicVerifier);
      },
      testMatch.error({ code: 'leyyo.security.basic.no-verifier' }),
    );
  });
});
