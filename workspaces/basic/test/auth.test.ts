import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  CALL_REQUEST,
  ForbiddenError,
  HandlerContext,
  logger,
  registry,
  UnauthorizedError,
} from '@leyyo/core';
import { caller, callerWriter } from '@leyyo/caller';
import {
  Authenticate,
  CredentialsInvalidError,
  PlainSecurityProvider,
  PlainTextCredentialsError,
} from '@leyyo/security';
import { basicAuth, type BasicVerifier } from '@leyyo/security-basic';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const verify: BasicVerifier = (user, password) =>
  user === 'ada' && password === 'p:ss'
    ? { userId: 'u-ada' }
    : user === 'bob' && password === 'pw'
      ? { userId: 'u-bob', tenantId: 'acme' }
      : undefined;

const plain = PlainSecurityProvider.create()
  .security({ schemes: { basic: basicAuth.scheme(verify) } })
  .attach();

function basic(text: string): string {
  return `Basic ${Buffer.from(text).toString('base64')}`;
}

async function authenticate(headers: Record<string, string>, isTls?: boolean, before?: () => void) {
  return asl.run('http', async () => {
    before?.();
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, { query: {}, headers, ...(isTls === undefined ? {} : { isTls }) });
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
      clientId: caller.clientId,
      actorId: caller.actorId,
      tenantId: caller.tenantId,
      userId: caller.userId,
    };
  });
}

describe('the basic scheme', () => {
  test('[security-t422] the tenant of the verifier is written, and nothing of a credential before it stays', async () => {
    const seen = await authenticate({ authorization: basic('bob:pw') }, true, () => {
      callerWriter.identify({ clientId: 'c1', actorId: 'a1', tenantId: 'globex' });
    });
    testMatch.like(seen, {
      userId: 'u-bob',
      clientId: undefined,
      actorId: undefined,
      tenantId: 'acme',
    });
  });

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

  test('[security-t254] credentials that came over plain HTTP are refused before they are checked; over TLS they pass', async () => {
    const refused = await testTool.rejectionOf(
      authenticate({ authorization: basic('ada:p:ss') }, false),
    );
    assert.ok(refused instanceof PlainTextCredentialsError);
    // The class of 403: the status follows the class.
    assert.ok(refused instanceof ForbiddenError);
    testMatch.same(refused.toPublicJSON().params, { scheme: 'basic' });
    // A wrong password over plain HTTP is refused the same way: it is never checked.
    await assert.rejects(
      authenticate({ authorization: basic('ada:wrong') }, false),
      PlainTextCredentialsError,
    );
    testMatch.like(await authenticate({ authorization: basic('ada:p:ss') }, true), { ok: true });
    // A transport that cannot tell passes.
    testMatch.like(await authenticate({ authorization: basic('ada:p:ss') }), { ok: true });
  });

  test('[security-t255] with plainTextReason plain HTTP passes, warned of once with the reason', async () => {
    const lines = logger.$testCapture();
    basicAuth.settings.configure({ plainTextReason: 'a mesh with mTLS between the pods' });
    try {
      testMatch.like(await authenticate({ authorization: basic('ada:p:ss') }, false), { ok: true });
      testMatch.like(await authenticate({ authorization: basic('ada:p:ss') }, false), { ok: true });
      const warned = lines.filter((l) => l.message === 'basic credentials came over plain HTTP');
      assert.equal(warned.length, 1);
      testMatch.like(warned[0]?.fields, { reason: 'a mesh with mTLS between the pods' });
    } finally {
      basicAuth.settings.$testReset();
      logger.$testReset();
    }
  });
});
