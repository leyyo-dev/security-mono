import { describe, expect, it } from 'vitest';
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
    const request: HttpRequest = {
      method: 'GET',
      path: '/',
      params: {},
      query: {},
      headers,
      body: undefined,
      files: {},
    };
    ctx.set(HTTP_REQUEST, request);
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
  it('[1.1.1] a right user and password write the user; the password may hold a colon', async () => {
    expect(await authenticate({ authorization: basic('ada:p:ss') })).toMatchObject({
      ok: true,
      scheme: 'basic',
      claims: { sub: 'u-ada' },
      userId: 'u-ada',
    });
  });

  it('[1.1.2] a wrong or malformed credential is a CredentialsInvalidError; none is 401', async () => {
    await expect(authenticate({ authorization: basic('ada:wrong') })).rejects.toBeInstanceOf(
      CredentialsInvalidError,
    );
    await expect(authenticate({ authorization: basic('no-colon') })).rejects.toBeInstanceOf(
      CredentialsInvalidError,
    );
    expect(await authenticate({ authorization: 'Bearer abc' })).toMatchObject({ ok: false });
    expect(await authenticate({})).toMatchObject({ ok: false });
  });

  it('[1.1.3] the scheme is registered once and needs a verifier', () => {
    expect(authSchemes.has('basic')).toBe(true);
    expect(() => {
      basicAuth.install(verify);
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.auth.scheme-set' }) as DeveloperError,
    );
    expect(() => {
      basicAuth.install(undefined as unknown as BasicVerifier);
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.basic.no-verifier' }) as DeveloperError,
    );
  });
});
