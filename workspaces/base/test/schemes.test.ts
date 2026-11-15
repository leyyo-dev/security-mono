import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { AUTH_CLAIMS, type AnyClass, type HandlerContext } from '@leyyo/core';
import { Authenticate, authSchemes, CredentialsInvalidError } from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('schemes-test');

type Raw = Record<string, string | undefined>;

/** A scheme reading `raw[name]`; the credential `bad` is refused. */
function scheme(name: string) {
  return {
    extract: (ctx: HandlerContext) => (ctx.raw as Raw | undefined)?.[name],
    verify: (credential: string, ctx: HandlerContext) => {
      if (credential === 'bad') {
        throw new CredentialsInvalidError();
      }
      ctx.set(AUTH_CLAIMS, { sub: credential });
    },
  };
}

@Api()
class SchemeApi {
  @Get('/both')
  @Authenticate('jwt', 'api-key')
  both(): string {
    return 'both';
  }

  @Get('/plain')
  @Authenticate()
  plain(): string {
    return 'plain';
  }
}

function run(member: string, raw: Raw, cls: AnyClass = SchemeApi) {
  return invokeHandler(cls, member, raw);
}

afterEach(() => {
  authSchemes.$testReset();
});

describe('[11.1] authentication schemes', () => {
  test('[11.1.1] the one credential of the listed schemes decides; none is 401, two are 400', async () => {
    authSchemes.register('jwt', scheme('jwt'));
    authSchemes.register('api-key', scheme('api-key'));
    testMatch.like(await run('both', { jwt: 'u1' }), { ok: true });
    testMatch.like(await run('both', { 'api-key': 'k1' }), { ok: true });
    testMatch.like(await run('both', {}), { status: 401 });
    testMatch.like(await run('both', { jwt: 'u1', 'api-key': 'k1' }), {
      status: 400,
      body: { name: 'leyyo.security.MultipleCredentialsError' },
    });
  });

  test('[11.1.2] an invalid credential never falls through to the next scheme', async () => {
    authSchemes.register('jwt', scheme('jwt'));
    authSchemes.register('api-key', scheme('api-key'));
    testMatch.like(await run('both', { jwt: 'bad' }), {
      status: 401,
      body: { name: 'leyyo.security.CredentialsInvalidError' },
    });
  });

  test('[11.1.3] a bare @Authenticate() uses the defaults', async () => {
    authSchemes.register('jwt', scheme('jwt'));
    authSchemes.register('api-key', scheme('api-key'));
    testMatch.same(authSchemes.defaults, ['jwt']);
    testMatch.like(await run('plain', { 'api-key': 'k1' }), { status: 401 });
    authSchemes.useDefaults('api-key');
    testMatch.like(await run('plain', { 'api-key': 'k1' }), { ok: true });
  });

  test('[11.1.4] an unknown scheme fails at start; a name is registered once', () => {
    authSchemes.register('jwt', scheme('jwt'));
    assert.throws(
      () => {
        authSchemes.verify();
      },
      testMatch.error({ code: 'leyyo.security.auth.unknown-scheme' }),
    );
    authSchemes.register('api-key', scheme('api-key'));
    authSchemes.verify();
    assert.throws(
      () => {
        authSchemes.register('jwt', scheme('jwt'));
      },
      testMatch.error({ code: 'leyyo.security.auth.scheme-set' }),
    );
    assert.throws(
      () => {
        authSchemes.useDefaults();
      },
      testMatch.error({ code: 'leyyo.security.auth.no-scheme' }),
    );
  });
});
