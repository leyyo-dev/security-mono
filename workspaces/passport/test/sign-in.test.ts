import { afterEach, describe, onTestFinished, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import type { BaseError } from '@leyyo/core';
import {
  asl,
  auditSignal,
  type AuditSignalEvent,
  CALL_REQUEST,
  ConfigValueError,
  HandlerContext,
  type CallRequest,
} from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import {
  HTTP_REQUEST,
  HTTP_RESPONSE,
  type CookieOptions,
  type HttpRequest,
} from '@leyyo/common-http';
import {
  FEDERATED_IDENTITY,
  passportSignIn,
  SignInFailedError,
  SignInUnavailableError,
  type FederatedIdentity,
  type PassportRequest,
  type PassportStrategy,
  type SignInResult,
} from '@leyyo/security-passport';
import { vitestKit } from '@leyyo/test/vitest';
import { Strategy as OAuth2Strategy } from 'passport-oauth2';

class Probe {
  signIn(): void {
    // The handler of a sign-in route.
  }
}

const SECRET = 'a-test-secret-of-the-sign-in-state-32b!';

/** What a call answered: its status, headers and cookies. */
interface Answer {
  status?: number;
  headers: Record<string, string>;
  cookies: Record<string, { value: string; options: CookieOptions | undefined }>;
}

interface Call {
  readonly result: SignInResult;
  readonly answer: Answer;
  readonly identity: FederatedIdentity | undefined;
}

/** Runs `authenticate` of the strategy on a request with the query and the cookie. */
async function signIn(
  name: string,
  given: Partial<HttpRequest> & { cookie?: string; isTls?: boolean } = {},
  options?: object,
): Promise<Call> {
  return asl.run('http', async () => {
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'signIn',
      raw: undefined,
    });
    const headers = {
      host: 'app.leyyo.dev',
      ...given.headers,
      ...(given.cookie === undefined ? {} : { cookie: given.cookie }),
    };
    ctx.setLocal(HTTP_REQUEST, {
      method: 'GET',
      path: '/auth/test',
      params: {},
      query: {},
      body: undefined,
      files: {},
      ...given,
      headers,
    });
    const call: CallRequest = {
      headers,
      query: given.query ?? {},
      ...(given.isTls === undefined ? {} : { isTls: given.isTls }),
    };
    ctx.setLocal(CALL_REQUEST, call);
    const answer: Answer = { headers: {}, cookies: {} };
    ctx.setLocal(HTTP_RESPONSE, {
      setStatus: (s) => {
        answer.status = s;
      },
      setHeader: (n, v) => {
        answer.headers[n] = v;
      },
      setContentType: () => undefined,
      setCookie: (n, v, o) => {
        answer.cookies[n] = { value: v, options: o };
      },
    });
    const result = await passportSignIn.authenticate(name, ctx, options);
    return { result, answer, identity: ctx.find(FEDERATED_IDENTITY) };
  });
}

/** A strategy that ends as the function says, with Passport's actions on `this`. */
function strategyOf(
  run: (
    this: Record<string, (...args: unknown[]) => void>,
    req: PassportRequest,
    options?: object,
  ) => unknown,
): PassportStrategy {
  return { name: 'hand', authenticate: run };
}

afterEach(() => {
  passportSignIn.$testReset();
});

describe('the state cookie', () => {
  test('[security-t328] a cookie that cannot be decoded is as good as none', async () => {
    passportSignIn.configure({ secret: SECRET });
    passportSignIn.use(
      'hand',
      strategyOf(function () {
        this['pass']?.();
      }),
    );
    const { result } = await signIn('hand');
    for (const cookie of ['leyyo-sign-in=%zz', '__Host-leyyo-sign-in=%zz', 'leyyo-sign-in=%']) {
      testMatch.same((await signIn('hand', { cookie })).result, result);
    }
  });
});

describe('passportSignIn.use', () => {
  test('[security-t274] strategies by name: kebab-case, once, an object with authenticate; unknown names and calls without HTTP are developer errors', async () => {
    const hand = strategyOf(function () {
      this['pass']?.();
    });
    passportSignIn.use('hand', hand);
    assert.deepEqual(passportSignIn.names, ['hand']);
    assert.throws(
      () => {
        passportSignIn.use('hand', hand);
      },
      testMatch.error({ code: 'leyyo.security.passport.strategy-set' }),
    );
    assert.throws(
      () => {
        passportSignIn.use('Google', hand);
      },
      testMatch.error({ code: 'leyyo.security.passport.invalid-name' }),
    );
    assert.throws(
      () => {
        passportSignIn.use('empty', {} as PassportStrategy);
      },
      testMatch.error({ code: 'leyyo.security.passport.no-strategy' }),
    );
    await assert.rejects(
      signIn('github'),
      testMatch.error({ code: 'leyyo.security.passport.unknown-strategy' }),
    );
    await assert.rejects(
      asl.run('event', () =>
        passportSignIn.authenticate(
          'hand',
          new HandlerContext({ context: 'event', host: Probe, member: 'signIn', raw: undefined }),
        ),
      ),
      testMatch.error({ code: 'leyyo.security.passport.no-http-request' }),
    );
  });
});

describe('passportSignIn.authenticate', () => {
  test("[security-t275] each of Passport's actions: success writes the identity, pass, fail is 401, an error 502, a refusal 401", async () => {
    passportSignIn.use(
      'ok',
      strategyOf(function () {
        this['success']?.({ id: 'u1' }, { scope: 'email' });
      }),
    );
    const ok = await signIn('ok');
    testMatch.like(ok.result, { outcome: 'success', strategy: 'ok', user: { id: 'u1' } });
    assert.deepEqual(ok.identity, { strategy: 'ok', user: { id: 'u1' }, info: { scope: 'email' } });
    passportSignIn.use(
      'skip',
      strategyOf(function () {
        this['pass']?.();
      }),
    );
    assert.deepEqual((await signIn('skip')).result, { outcome: 'pass' });

    const cases: [string, () => unknown, typeof BaseError, number][] = [
      [
        'denied',
        function (this: Record<string, (...a: unknown[]) => void>) {
          this['fail']?.({ message: 'no' }, 403);
        },
        SignInFailedError,
        401,
      ],
      [
        'down',
        function (this: Record<string, (...a: unknown[]) => void>) {
          this['error']?.(new Error('ECONNREFUSED'));
        },
        SignInUnavailableError,
        502,
      ],
      [
        'thrown',
        () => {
          throw new TypeError('bug in a strategy');
        },
        SignInUnavailableError,
        502,
      ],
      ['rejected', () => Promise.reject(new Error('async')), SignInUnavailableError, 502],
      [
        'refused',
        function (this: Record<string, (...a: unknown[]) => void>) {
          const e = new Error('invalid_grant');
          e.name = 'TokenError';
          this['error']?.(e);
        },
        SignInFailedError,
        401,
      ],
    ];
    for (const [name, run, cls, status] of cases) {
      passportSignIn.use(name, strategyOf(run));
      await assert.rejects(signIn(name), (e: unknown) => {
        assert.ok(e instanceof cls, name);
        assert.equal(e.params['$status'], status);
        assert.equal(e.params['strategy'], name);
        return true;
      });
    }
  });

  test('[security-t418] an audit trail is told a sign-in that failed, not one that only named the user', async () => {
    const told: AuditSignalEvent[] = [];
    onTestFinished(auditSignal.listen({ name: 'test', report: (e) => told.push(e) }));
    passportSignIn.use(
      'known',
      strategyOf(function (this: Record<string, (...a: unknown[]) => void>) {
        this['success']?.({ id: 'u-1' });
      }),
    );
    passportSignIn.use(
      'denied',
      strategyOf(function (this: Record<string, (...a: unknown[]) => void>) {
        this['fail']?.({ message: 'no' }, 401);
      }),
    );
    await signIn('known');
    assert.deepEqual(told, []);
    await assert.rejects(signIn('denied'), (e: unknown) => {
      const target = 'passport.denied';
      assert.deepEqual(told, [{ action: 'user.sign-in', kind: 'sign-in', target, error: e }]);
      return true;
    });
  });

  test('[security-t276] a strategy that never ends is a 502 after timeoutMs; a second action is ignored', async () => {
    passportSignIn.configure({ timeoutMs: 20 });
    passportSignIn.use(
      'stuck',
      strategyOf(() => undefined),
    );
    await assert.rejects(signIn('stuck'), (e: unknown) => {
      assert.ok(e instanceof SignInUnavailableError);
      assert.equal(e.params['reason'], 'timeout');
      return true;
    });
    passportSignIn.use(
      'twice',
      strategyOf(function () {
        this['success']?.({ id: 'first' });
        this['fail']?.();
      }),
    );
    testMatch.like((await signIn('twice')).result, { outcome: 'success', user: { id: 'first' } });
  });

  test('[security-t277] the request a strategy reads: url with the query, headers by any case, the scheme of the call', async () => {
    const seen: { req?: PassportRequest } = {};
    passportSignIn.use(
      'look',
      strategyOf(function (req) {
        seen.req = req;
        this['pass']?.();
      }),
    );
    await signIn('look', {
      path: '/auth/look/callback',
      query: { code: 'c1', scope: ['a', 'b'] },
      headers: { 'x-test': 'yes' },
      isTls: true,
    });
    const req = seen.req;
    assert.ok(req !== undefined);
    assert.equal(req.url, '/auth/look/callback?code=c1&scope=a&scope=b');
    assert.equal(req.originalUrl, req.url);
    assert.equal(req.get('X-Test'), 'yes');
    assert.equal(req.header('host'), 'app.leyyo.dev');
    assert.equal(req.protocol, 'https');
    assert.equal(req.connection.encrypted, true);
    assert.equal(req.app.get('trust proxy'), undefined);
    await signIn('look', { isTls: false });
    assert.equal(seen.req?.protocol, 'http');
  });
});

describe('the state of a sign-in', () => {
  // The identity provider: its token endpoint takes the code and the PKCE verifier.
  let lastVerifier: string | undefined;
  const idp = vitestKit.useHttpServer((request) => {
    const form = new URLSearchParams(request.text);
    lastVerifier = form.get('code_verifier') ?? undefined;
    if (form.get('code') !== 'good-code') {
      return { status: 400, body: { error: 'invalid_grant' } };
    }
    return { body: { access_token: 'at-1', token_type: 'Bearer', expires_in: 300 } };
  });

  function useOAuth2(): void {
    passportSignIn.configure({ secret: SECRET });
    passportSignIn.use(
      'acme',
      new OAuth2Strategy(
        {
          authorizationURL: 'https://id.acme.example/authorize',
          tokenURL: `${idp().url}/token`,
          clientID: 'orders',
          clientSecret: 'client-secret',
          callbackURL: 'https://app.leyyo.dev/auth/acme/callback',
          state: true,
          pkce: true,
        },
        (
          accessToken: string,
          _refresh: string,
          _profile: unknown,
          done: (e: null, user: object) => void,
        ) => {
          done(null, { accessToken });
        },
      ) as unknown as PassportStrategy,
    );
  }

  /** The start: the redirect and the state cookie. */
  async function start(): Promise<{ location: URL; cookie: string }> {
    const call = await signIn('acme', { path: '/auth/acme' }, { scope: ['openid'] });
    assert.equal(call.result.outcome, 'redirect');
    const location = new URL(call.answer.headers['Location'] ?? '');
    const cookie = call.answer.cookies['leyyo-sign-in']?.value ?? '';
    return { location, cookie };
  }

  test('[security-t278] passport-oauth2 with state and PKCE: start redirects with the state in an encrypted cookie, the callback signs in', async () => {
    useOAuth2();
    const call = await signIn('acme', { path: '/auth/acme' }, { scope: ['openid'] });
    testMatch.like(call.result, { outcome: 'redirect', status: 302 });
    assert.equal(call.answer.status, 302);
    assert.equal(call.answer.headers['Cache-Control'], 'no-store');
    const location = new URL(call.answer.headers['Location'] ?? '');
    assert.equal(location.origin + location.pathname, 'https://id.acme.example/authorize');
    assert.equal(location.searchParams.get('code_challenge_method'), 'S256');
    const state = location.searchParams.get('state') ?? '';
    assert.ok(state.length > 0);
    const cookie = call.answer.cookies['leyyo-sign-in'];
    assert.ok(cookie !== undefined);
    testMatch.like(cookie.options, {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      path: '/',
      maxAge: 600,
    });
    // The state and the verifier are not readable in the cookie.
    assert.equal(cookie.value.split('.').length, 5);
    assert.ok(!cookie.value.includes(state));

    const callback = await signIn('acme', {
      path: '/auth/acme/callback',
      query: { code: 'good-code', state },
      cookie: `other=1; leyyo-sign-in=${cookie.value}`,
    });
    testMatch.like(callback.result, {
      outcome: 'success',
      strategy: 'acme',
      user: { accessToken: 'at-1' },
    });
    assert.deepEqual(callback.identity?.user, { accessToken: 'at-1' });
    // The verifier of the start reached the token endpoint and matches the challenge.
    const challenge = createHash('sha256')
      .update(lastVerifier ?? '')
      .digest('base64url');
    assert.equal(location.searchParams.get('code_challenge'), challenge);
    // The used state is gone: the cookie is deleted.
    testMatch.like(callback.answer.cookies['leyyo-sign-in'], { value: '', options: { maxAge: 0 } });
  });

  test('[security-t279] a forged or replayed callback is refused: another state, no cookie, a changed or expired cookie, a refused code', async () => {
    useOAuth2();
    const { location, cookie } = await start();
    const state = location.searchParams.get('state') ?? '';
    const callbacks: { query: Record<string, string>; cookie?: string }[] = [
      { query: { code: 'good-code', state: 'forged' }, cookie: `leyyo-sign-in=${cookie}` },
      { query: { code: 'good-code', state } },
      { query: { code: 'good-code', state }, cookie: `leyyo-sign-in=${cookie.slice(0, -4)}AAAA` },
      { query: { code: 'bad-code', state }, cookie: `leyyo-sign-in=${cookie}` },
      { query: { error: 'access_denied' }, cookie: `leyyo-sign-in=${cookie}` },
    ];
    for (const given of callbacks) {
      await assert.rejects(
        signIn('acme', { path: '/auth/acme/callback', ...given }),
        SignInFailedError,
        JSON.stringify(given.query),
      );
    }
    // A cookie of another secret is no state either.
    passportSignIn.configure({ secret: `${SECRET}-rotated` });
    await assert.rejects(
      signIn('acme', {
        path: '/auth/acme/callback',
        query: { code: 'good-code', state },
        cookie: `leyyo-sign-in=${cookie}`,
      }),
      SignInFailedError,
    );
    // An expired state.
    passportSignIn.configure({ secret: SECRET, stateMaxAgeSeconds: 1 });
    const late = await start();
    await new Promise((resolve) => setTimeout(resolve, 2100));
    await assert.rejects(
      signIn('acme', {
        path: '/auth/acme/callback',
        query: { code: 'good-code', state: late.location.searchParams.get('state') ?? '' },
        cookie: `leyyo-sign-in=${late.cookie}`,
      }),
      SignInFailedError,
    );
  });

  test('[security-t280] a strategy with a state needs a secret of 32 bytes; one without a state needs none; cookie settings', async () => {
    useOAuth2();
    passportSignIn.configure({ secret: 'short' });
    await assert.rejects(signIn('acme', { path: '/auth/acme' }), ConfigValueError);
    passportSignIn.configure({});
    passportSignIn.use(
      'stateless',
      strategyOf(function () {
        this['redirect']?.('https://id.acme.example/authorize', 303);
      }),
    );
    const call = await signIn('stateless');
    testMatch.like(call.result, { outcome: 'redirect', status: 303 });
    assert.deepEqual(call.answer.cookies, {});
    // SameSite=None (a form_post callback) is always Secure; the name and path come from settings.
    passportSignIn.configure({
      secret: SECRET,
      cookieName: 'acme-state',
      cookiePath: '/auth',
      cookieSameSite: 'none',
    });
    const none = await signIn('acme', { path: '/auth/acme' });
    testMatch.like(none.answer.cookies['acme-state']?.options, {
      sameSite: 'none',
      secure: true,
      path: '/auth',
    });
  });
});
