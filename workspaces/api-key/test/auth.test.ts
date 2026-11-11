import { afterEach, describe, expect, it } from 'vitest';
import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  HandlerContext,
  registry,
  type DeveloperError,
} from '@leyyo/core';
import { HTTP_REQUEST, type HttpRequest } from '@leyyo/server';
import { caller } from '@leyyo/caller';
import { Authenticate, CredentialsInvalidError } from '@leyyo/security';
import { apiKeyAuth, type ApiKeyVerifier } from '@leyyo/security-api-key';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const verify: ApiKeyVerifier = (key) =>
  key === 'k-partner' ? { clientId: 'partner-a', userId: 'u-bot' } : undefined;

apiKeyAuth.install(verify);

afterEach(() => {
  apiKeyAuth.settings.$testReset();
});

async function authenticate(given: Pick<HttpRequest, 'headers' | 'query'>) {
  return asl.run('http', async () => {
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.set(HTTP_REQUEST, {
      method: 'GET',
      path: '/',
      params: {},
      body: undefined,
      files: {},
      ...given,
    });
    const ok = await registry.get(Authenticate).invoke(ctx, ['api-key']);
    return {
      ok,
      scheme: ctx.find(AUTH_SCHEME),
      claims: ctx.find(AUTH_CLAIMS),
      clientId: caller.clientId,
      userId: caller.userId,
    };
  });
}

describe('[1.1] the api-key scheme', () => {
  it('[1.1.1] a known key in the header writes the client and the user', async () => {
    expect(await authenticate({ headers: { 'api-key': 'k-partner' }, query: {} })).toMatchObject({
      ok: true,
      scheme: 'api-key',
      claims: { azp: 'partner-a', sub: 'u-bot' },
      clientId: 'partner-a',
      userId: 'u-bot',
    });
  });

  it('[1.1.2] an unknown key is a CredentialsInvalidError; none is 401', async () => {
    await expect(
      authenticate({ headers: { 'api-key': 'k-other' }, query: {} }),
    ).rejects.toBeInstanceOf(CredentialsInvalidError);
    expect(await authenticate({ headers: {}, query: {} })).toMatchObject({ ok: false });
  });

  it('[1.1.3] the query is read only when it is turned on', async () => {
    const given = { headers: {}, query: { apiKey: 'k-partner' } };
    expect(await authenticate(given)).toMatchObject({ ok: false });
    apiKeyAuth.settings.configure({ query: true });
    expect(await authenticate(given)).toMatchObject({ ok: true });
  });

  it('[1.1.4] the scheme needs a verifier', () => {
    expect(() => {
      apiKeyAuth.install(undefined as unknown as ApiKeyVerifier);
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.api-key.no-verifier' }) as DeveloperError,
    );
  });
});
