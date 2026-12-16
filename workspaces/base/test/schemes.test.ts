import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  AUTH_CLAIMS,
  Container,
  errorHeaders,
  lifecycleExtensions,
  logger,
  Output,
  provider,
  securityDocs,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import { Authenticate, CredentialsInvalidError, secretMatcher } from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('schemes-test');

type Raw = Record<string, string | undefined>;

/** A class no authentication runs on. */
class Probe {
  probe(): string {
    return 'probe';
  }
}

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
  @Output('string')
  both(): string {
    return 'both';
  }

  @Get('/plain')
  @Authenticate()
  @Output('string')
  plain(): string {
    return 'plain';
  }
}

function run(member: string, raw: Raw, cls: AnyClass = SchemeApi) {
  return invokeHandler(cls, member, raw);
}

const both = { jwt: scheme('jwt'), 'api-key': scheme('api-key') };

/** Runs the start check of the schemes. */
function verifyAtStart(): void {
  lifecycleExtensions
    .list()
    .find((e) => e.name === 'leyyo.security.auth-schemes')
    ?.attach(new Container({ classes: [] }));
}

afterEach(() => {
  provider.$testClear('security');
});

describe('authentication schemes', () => {
  test('[security-t100] the one credential of the listed schemes decides; none is 401, two are 400', async () => {
    attachSecurity({}, { schemes: both });
    testMatch.like(await run('both', { jwt: 'u1' }), { ok: true });
    testMatch.like(await run('both', { 'api-key': 'k1' }), { ok: true });
    testMatch.like(await run('both', {}), { status: 401 });
    testMatch.like(await run('both', { jwt: 'u1', 'api-key': 'k1' }), {
      status: 400,
      body: { name: 'leyyo.security.MultipleCredentialsError' },
    });
  });

  test('[security-t178] every 401 asks with the challenges of the schemes tried, in their order', async () => {
    const challenged = {
      jwt: { ...scheme('jwt'), challenge: () => 'Bearer' },
      'api-key': scheme('api-key'),
      basic: { ...scheme('basic'), challenge: () => 'Basic realm="api", charset="UTF-8"' },
    };
    attachSecurity({}, { schemes: challenged });
    const header = (result: unknown): string | undefined =>
      errorHeaders.of((result as { error?: unknown }).error)?.['WWW-Authenticate'];
    // No credential: the core's failure of the check, with the challenges.
    const none = await run('both', {});
    testMatch.like(none, {
      status: 401,
      body: {
        name: 'leyyo.core.UnauthorizedError',
        params: { middleware: 'leyyo.security.Authenticate' },
      },
    });
    assert.equal(header(none), 'Bearer');
    // A refused credential keeps its own error and asks again; a scheme without one adds nothing.
    const refused = await run('both', { 'api-key': 'bad' });
    testMatch.like(refused, {
      status: 401,
      body: { name: 'leyyo.security.CredentialsInvalidError' },
    });
    assert.equal(header(refused), 'Bearer');
    attachSecurity({}, { schemes: challenged, defaultSchemes: ['jwt', 'basic'] });
    assert.equal(header(await run('plain', {})), 'Bearer, Basic realm="api", charset="UTF-8"');
    attachSecurity({}, { schemes: { 'api-key': scheme('api-key') }, defaultSchemes: ['api-key'] });
    assert.equal(header(await run('plain', {})), undefined);
  });

  test('[security-t101] an invalid credential never falls through to the next scheme', async () => {
    attachSecurity({}, { schemes: both });
    testMatch.like(await run('both', { jwt: 'bad' }), {
      status: 401,
      body: { name: 'leyyo.security.CredentialsInvalidError' },
    });
  });

  test('[security-t102] a bare @Authenticate() uses the default schemes of the provider', async () => {
    testMatch.same(attachSecurity({}, { schemes: both }).defaultSchemes, ['jwt']);
    testMatch.like(await run('plain', { 'api-key': 'k1' }), { status: 401 });
    attachSecurity({}, { schemes: both, defaultSchemes: ['api-key'] });
    testMatch.like(await run('plain', { 'api-key': 'k1' }), { ok: true });
  });

  test('[security-t250] the API documents get the schemes that describe themselves and what each route accepts', () => {
    const described = { ...scheme('jwt'), document: () => ({ type: 'http', scheme: 'bearer' }) };
    attachSecurity({}, { schemes: { ...both, jwt: described }, defaultSchemes: ['api-key'] });
    verifyAtStart();
    const source = securityDocs.source;
    assert.ok(source !== undefined);
    testMatch.same(source.schemes(), { jwt: { type: 'http', scheme: 'bearer' } });
    testMatch.same(source.schemesOf(SchemeApi, 'both'), ['jwt', 'api-key']);
    testMatch.same(source.schemesOf(SchemeApi, 'plain'), ['api-key']);
    // A class without @Authenticate, the application adding none.
    assert.equal(source.schemesOf(Probe, 'probe'), undefined);
    securityDocs.$testReset();
  });

  test('[security-t103] an unknown scheme fails at start, also among the defaults', () => {
    attachSecurity({}, { schemes: { jwt: scheme('jwt') } });
    assert.throws(verifyAtStart, testMatch.error({ code: 'leyyo.security.auth.unknown-scheme' }));
    attachSecurity({}, { schemes: both, defaultSchemes: ['basic'] });
    assert.throws(verifyAtStart, testMatch.error({ code: 'leyyo.security.auth.unknown-scheme' }));
    attachSecurity({}, { schemes: both });
    verifyAtStart();
  });

  test('[security-t231] the WWW-Authenticate header goes beside the error, never into the body or the logs', async () => {
    const challenge = 'Bearer realm="challenge-q7"';
    attachSecurity(
      {},
      {
        schemes: { ...both, jwt: { ...scheme('jwt'), challenge: () => challenge } },
      },
    );
    const lines = logger.$testCapture();
    try {
      for (const raw of [{}, { jwt: 'bad' }]) {
        const result = await run('both', raw);
        testMatch.like(result, { status: 401 });
        const error = (result as { error?: { message?: unknown; params?: unknown } }).error;
        assert.equal(errorHeaders.of(error)?.['WWW-Authenticate'], challenge);
        const told = JSON.stringify({
          body: result.body,
          message: error?.message,
          params: error?.params,
          lines,
        });
        assert.equal(told.includes('challenge-q7'), false);
        assert.equal(told.includes('WWW-Authenticate'), false);
      }
    } finally {
      logger.$testReset();
    }
  });
});

describe('secretMatcher', () => {
  test('[security-t104] equals compares secrets of any length', () => {
    assert.equal(secretMatcher.equals('k-partner', 'k-partner'), true);
    assert.equal(secretMatcher.equals('k-partner', 'k-partnex'), false);
    assert.equal(secretMatcher.equals('k', 'k-partner'), false);
    assert.equal(secretMatcher.equals('', ''), true);
  });

  test('[security-t105] a secret matches its stored hash, in either case of hex', () => {
    const stored = secretMatcher.hash('k-partner');
    assert.match(stored, /^[0-9a-f]{64}$/);
    assert.equal(secretMatcher.equalsHash('k-partner', stored), true);
    assert.equal(secretMatcher.equalsHash('k-partner', stored.toUpperCase()), true);
    assert.equal(secretMatcher.equalsHash('k-other', stored), false);
    assert.equal(secretMatcher.equalsHash('k-partner', 'not-a-hash'), false);
  });
});
