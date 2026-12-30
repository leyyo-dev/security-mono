import { afterEach, describe, test } from 'vitest';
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
  type CallRequest,
  UnauthorizedError,
} from '@leyyo/core';
import { caller, callerWriter } from '@leyyo/caller';
import { Authenticate, CredentialsInvalidError, PlainSecurityProvider } from '@leyyo/security';
import { apiKeyAuth, type ApiKeyVerifier } from '@leyyo/security-api-key';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const verify: ApiKeyVerifier = (key) =>
  key === 'k-partner'
    ? { clientId: 'partner-a', userId: 'u-bot' }
    : key === 'k-tenant'
      ? { clientId: 'partner-b', tenantId: 'acme' }
      : undefined;

PlainSecurityProvider.create()
  .security({ schemes: { 'api-key': apiKeyAuth.scheme(verify) } })
  .attach();

afterEach(() => {
  apiKeyAuth.settings.$testReset();
});

async function authenticate(given: CallRequest, before?: () => void) {
  return asl.run('http', async () => {
    before?.();
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, given);
    // No credential of the schemes is a 401 with their challenges (WWW-Authenticate).
    const ok = await registry
      .get(Authenticate)
      .invoke(ctx, ['api-key'])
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

describe('the api-key scheme', () => {
  test('[security-t421] the tenant of the verifier is written, and nothing of a credential before it stays', async () => {
    const seen = await authenticate({ headers: { 'api-key': 'k-tenant' }, query: {} }, () => {
      callerWriter.identify({ userId: 'u1', actorId: 'a1', tenantId: 'globex' });
    });
    testMatch.like(seen, {
      clientId: 'partner-b',
      userId: undefined,
      actorId: undefined,
      tenantId: 'acme',
    });
  });

  test('[security-t29] a known key in the header writes the client and the user', async () => {
    testMatch.like(await authenticate({ headers: { 'api-key': 'k-partner' }, query: {} }), {
      ok: true,
      scheme: 'api-key',
      claims: { azp: 'partner-a', sub: 'u-bot' },
      clientId: 'partner-a',
      userId: 'u-bot',
    });
  });

  test('[security-t30] an unknown key is a CredentialsInvalidError; none is 401', async () => {
    await assert.rejects(
      authenticate({ headers: { 'api-key': 'k-other' }, query: {} }),
      CredentialsInvalidError,
    );
    testMatch.like(await authenticate({ headers: {}, query: {} }), { ok: false });
  });

  test('[security-t31] the query is read only when it is turned on', async () => {
    const given = { headers: {}, query: { apiKey: 'k-partner' } };
    testMatch.like(await authenticate(given), { ok: false });
    apiKeyAuth.settings.configure({ query: true });
    testMatch.like(await authenticate(given), { ok: true });
  });

  test('[security-t32] the scheme needs a verifier', () => {
    assert.throws(
      () => {
        apiKeyAuth.scheme(undefined as unknown as ApiKeyVerifier);
      },
      testMatch.error({ code: 'leyyo.security.api-key.no-verifier' }),
    );
  });

  test('[security-t228] the key is never kept or logged, whether it is known or not', async () => {
    const lines = logger.$testCapture();
    try {
      const known = await authenticate({ headers: { 'api-key': 'k-partner' }, query: {} });
      const refused = await testTool.rejectionOf(
        authenticate({ headers: { 'api-key': 'k-secret-other' }, query: {} }),
      );
      assert.ok(refused instanceof CredentialsInvalidError);
      const kept = JSON.stringify({
        known,
        message: refused.message,
        params: refused.params,
        stack: refused.stack,
        lines,
      });
      assert.equal(kept.includes('k-partner'), false);
      assert.equal(kept.includes('k-secret-other'), false);
    } finally {
      logger.$testReset();
    }
  });

  test('[security-t249] a scheme of its own reads its sources in order, cookies too, and describes the first for OpenAPI', () => {
    const own = apiKeyAuth.scheme(verify, {
      from: [
        { in: 'cookie', name: 'partner_key' },
        { in: 'query', name: 'key' },
      ],
    });
    const extract = (request: CallRequest): string | undefined =>
      asl.run('http', () => {
        const ctx = new HandlerContext({
          context: 'http',
          host: Probe,
          member: 'probe',
          raw: undefined,
        });
        ctx.setLocal(CALL_REQUEST, request);
        return own.extract(ctx);
      });
    assert.equal(
      extract({ headers: { cookie: 'theme=dark; partner_key=k%2Dpartner' }, query: { key: 'q' } }),
      'k-partner',
    );
    assert.equal(extract({ headers: { cookie: 'theme=dark' }, query: { key: 'q' } }), 'q');
    // The default header is not among its sources.
    assert.equal(extract({ headers: { 'api-key': 'k-partner' }, query: {} }), undefined);
    testMatch.same(own.document?.(), { type: 'apiKey', in: 'cookie', name: 'partner_key' });
    testMatch.same(apiKeyAuth.scheme(verify).document?.(), {
      type: 'apiKey',
      in: 'header',
      name: 'Api-Key',
    });
    for (const from of [[], [{ in: 'body', name: 'key' }], [{ in: 'header', name: ' ' }]]) {
      assert.throws(
        () => apiKeyAuth.scheme(verify, { from: from as never }),
        testMatch.error({ code: 'leyyo.security.api-key.wrong-source' }),
      );
    }
  });
});
