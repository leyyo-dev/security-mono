import { createHmac } from 'node:crypto';
import { generateKeyPairSync } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, onTestFinished, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  AUTH_TOKEN,
  CALL_REQUEST,
  type CallRequest,
  config,
  ConfigValueError,
  DeveloperError,
  envSource,
  GROUPS,
  HandlerContext,
  PERMISSIONS,
  provider,
  registry,
  ROLES,
  ServiceUnavailableError,
  UnauthorizedError,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { caller } from '@leyyo/caller';
import { Authenticate, revocations } from '@leyyo/security';
import {
  JwtAuthConfig,
  KeySetUnavailableError,
  jose,
  JwtSecurityProvider,
  JwtSecuritySetup,
  type JwtSecuritySetupOptions,
  TokenExpiredError,
  TokenInvalidError,
  TokenRevokedError,
} from '@leyyo/security-jwt';
import { vitestKit } from '@leyyo/test/vitest';
import { FetchProvider } from '@leyyo/http-fetch';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const SECRET = 'a-test-secret-of-at-least-32-bytes!!';
const ISS = 'https://id.leyyo.dev';
const AUD = 'orders';
/** The issuer and the audience every verification needs outside a local run. */
const TRUST = { issuers: [ISS], audiences: [AUD] };

/** An HS256 token with the claims, valid for an hour unless `exp` is given. */
async function hs256(claims: jose.JWTPayload): Promise<string> {
  return new jose.SignJWT({ iss: ISS, aud: AUD, ...claims })
    .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
    .setIssuedAt()
    .setExpirationTime(claims.exp ?? '1h')
    .sign(new TextEncoder().encode(SECRET));
}

/**
 * Runs `@Authenticate` in a call of the kind (`http`, or `ws` with the upgrade request); returns
 * its answer and what it wrote.
 */
async function authenticate(
  given: Partial<CallRequest>,
  kind = 'http',
): Promise<{
  ok: boolean;
  claims: Readonly<Record<string, unknown>> | undefined;
  groups: readonly string[] | undefined;
  permissions: readonly string[] | undefined;
  roles: readonly string[] | undefined;
  scheme: string | undefined;
  token: string | undefined;
  userId: string | undefined;
  clientId: string | undefined;
  sessionId: string | undefined;
  actorId: string | undefined;
  tenantId: string | undefined;
}> {
  return asl.run(kind, async () => {
    const ctx = new HandlerContext({
      context: kind,
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, { query: {}, headers: {}, ...given });
    // No credential of the schemes is a 401 with their challenges (WWW-Authenticate).
    const ok = await registry
      .get(Authenticate)
      .invoke(ctx, undefined)
      .catch((e: unknown) => {
        if (e instanceof UnauthorizedError && e.constructor === UnauthorizedError) {
          return false;
        }
        throw e;
      });
    return {
      ok,
      claims: ctx.find(AUTH_CLAIMS),
      groups: ctx.find(GROUPS),
      permissions: ctx.find(PERMISSIONS),
      roles: ctx.find(ROLES),
      scheme: ctx.find(AUTH_SCHEME),
      token: ctx.find(AUTH_TOKEN),
      userId: caller.userId,
      clientId: caller.clientId,
      sessionId: caller.sessionId,
      actorId: caller.actorId,
      tenantId: caller.tenantId,
    };
  });
}

/** Attaches a JWT security provider, in place of the one attached before. */
function attachJwt(): JwtSecurityProvider {
  provider.$testClear('security');
  return JwtSecurityProvider.create().attach();
}

let jwtAuth = attachJwt();

// The key set is fetched through the http-client provider the application attaches.
beforeAll(() => {
  FetchProvider.create().attach();
});

afterAll(() => {
  provider.$testClear('http-client');
});

afterEach(() => {
  config.$testReset();
  jwtAuth = attachJwt();
});

describe('JwtSecurityProvider.tokenOf', () => {
  test('[security-t136] takes the token of the scheme, in any case', () => {
    assert.equal(jwtAuth.tokenOf('Bearer abc'), 'abc');
    assert.equal(jwtAuth.tokenOf('bearer  abc '), 'abc');
    assert.equal(jwtAuth.tokenOf('Basic abc'), undefined);
    assert.equal(jwtAuth.tokenOf('Bearer a b'), undefined);
    assert.equal(jwtAuth.tokenOf(undefined), undefined);
  });
});

describe('JwtSecurityProvider.verify with a secret', () => {
  test('[security-t137] gives the claims of a valid token', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    assert.equal((await jwtAuth.verify(await hs256({ sub: 'u1' }))).sub, 'u1');
  });

  test('[security-t138] an expired token is a TokenExpiredError', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, clockToleranceSeconds: 0 });
    const token = await hs256({ sub: 'u1', exp: Math.floor(Date.now() / 1000) - 60 });
    await assert.rejects(jwtAuth.verify(token), TokenExpiredError);
  });

  test('[security-t139] a wrong signature, issuer, audience or client is a TokenInvalidError', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: 'another-secret-of-at-least-32-bytes!!' });
    await assert.rejects(jwtAuth.verify(await hs256({ sub: 'u1' })), TokenInvalidError);
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    await assert.rejects(
      jwtAuth.verify(await hs256({ iss: 'https://evil.com' })),
      TokenInvalidError,
    );
    await assert.rejects(jwtAuth.verify(await hs256({ aud: 'billing' })), TokenInvalidError);
    jwtAuth.settings.configure({ allowedClients: ['web'] });
    await assert.rejects(jwtAuth.verify(await hs256({ azp: 'mobile' })), TokenInvalidError);
    assert.equal((await jwtAuth.verify(await hs256({ client_id: 'web' })))['client_id'], 'web');
  });

  test('[security-t140] without a key it is a developer error', async () => {
    await assert.rejects(jwtAuth.verify('x.y.z'), (e: unknown) => {
      assert.ok(((e) => e instanceof DeveloperError && e.code === 'leyyo.security.jwt.no-key')(e));
      // The fix names the keys, that they are read at load, and the options in code.
      const fix = String((e as DeveloperError).params['fix']);
      for (const part of ['SECURITY_JWT_SECRET', 'read once, at load', '.jwt({ secret })']) {
        assert.ok(fix.includes(part), part);
      }
      return true;
    });
  });

  test('[security-t141] takes its settings from SECURITY_JWT_*', async () => {
    config.load({
      sources: [
        envSource({
          env: {
            SECURITY_JWT_SECRET: SECRET,
            SECURITY_JWT_ISSUERS: ISS,
            SECURITY_JWT_AUDIENCES: 'a;b',
          },
        }),
      ],
    });
    assert.equal((await jwtAuth.verify(await hs256({ aud: 'b' }))).aud, 'b');
    assert.equal(new JwtAuthConfig().header, 'Authorization');
  });
});

describe('JwtSecurityProvider.verify with a key set', () => {
  let jwk: jose.JWK;
  let privateKey: CryptoKey;
  const server = vitestKit.useHttpServer(() => ({ body: { keys: [jwk] } }));

  beforeAll(async () => {
    const pair = await jose.generateKeyPair('RS256');
    privateKey = pair.privateKey;
    jwk = { ...(await jose.exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256' };
  });

  test('[security-t142] verifies a token signed by a key of the set', async () => {
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: `${server().url}/jwks`,
      algorithms: ['RS256'],
    });
    const token = await new jose.SignJWT({ sub: 'u2', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);
    assert.equal((await jwtAuth.verify(token)).sub, 'u2');
  });

  test('[security-t143] an unreachable key set is a ServiceUnavailableError; a malformed URL a developer error', async () => {
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: 'http://127.0.0.1:1/jwks',
      jwksTimeoutMs: 500,
    });
    const token = await new jose.SignJWT({ sub: 'u2', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .sign(privateKey);
    await assert.rejects(jwtAuth.verify(token), ServiceUnavailableError);
    jwtAuth.settings.configure({ jwksUrl: 'not a url' });
    await assert.rejects(jwtAuth.verify(token), (e: unknown) => {
      assert.ok(
        ((e) => e instanceof DeveloperError && e.code === 'leyyo.security.jwt.invalid-jwks-url')(e),
      );
      return true;
    });
  });

  test('[security-t225] an http:// key set off loopback is refused in every environment, without an exception (common-1660)', async () => {
    const token = await new jose.SignJWT({ sub: 'u2', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);
    for (const environment of ['production', 'development']) {
      config.$testReset();
      config.load({ sources: [testTool.source({ DEPLOY_ENV: environment })] });
      jwtAuth = attachJwt();
      jwtAuth.settings.configure({ ...TRUST, jwksUrl: 'http://idp.example/jwks' });
      await assert.rejects(
        jwtAuth.verify(token),
        testMatch.error({ code: 'leyyo.security.jwt.insecure-jwks-url' }),
      );
    }
  });

  test('[security-t144] without an http-client provider the key set is a developer error, not a 503', async () => {
    provider.$testClear('http-client');
    onTestFinished(() => {
      FetchProvider.create().attach();
    });
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: `${server().url}/no-provider`,
      algorithms: ['RS256'],
    });
    const token = await new jose.SignJWT({ sub: 'u2', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);
    const error = await testTool.rejectionOf(jwtAuth.verify(token));
    assert.ok(error instanceof DeveloperError);
    assert.ok(!(error instanceof ServiceUnavailableError));
    assert.equal(error.code, 'leyyo.core.provider.missing');
    assert.equal(typeof error.params['fix'], 'string');
  });
});

describe('@Authenticate', () => {
  test('[security-t145] a verified token writes the claims, the scheme, the token and the caller', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const token = await hs256({ sub: 'u1', azp: 'web', sid: 's1', groups: ['sales', 'hr'] });
    const result = await authenticate({ headers: { authorization: `Bearer ${token}` } });
    testMatch.like(result, {
      ok: true,
      scheme: 'jwt',
      token,
      groups: undefined,
      userId: 'u1',
      clientId: 'web',
      sessionId: 's1',
    });
    assert.equal(result.claims?.['sub'], 'u1');
  });

  test('[security-t146] without the header, or with it off, the answer is no', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    assert.equal((await authenticate({})).ok, false);
    const token = await hs256({ sub: 'u1' });
    jwtAuth.settings.configure({ isEnabled: false });
    assert.equal((await authenticate({ headers: { authorization: `Bearer ${token}` } })).ok, false);
  });

  test('[security-t147] never takes the token from the query, only from the header', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const value = `Bearer ${await hs256({ sub: 'u1' })}`;
    assert.equal((await authenticate({ query: { '--authorization': value } })).ok, false);
    jwtAuth.settings.configure({ header: 'Api-Token' });
    assert.equal((await authenticate({ query: { '--api-token': value } })).ok, false);
    assert.equal((await authenticate({ headers: { 'api-token': value } })).ok, true);
  });

  test('[security-t148] a token that cannot be accepted fails the call with its error', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    await assert.rejects(
      authenticate({ headers: { authorization: 'Bearer not-a-token' } }),
      TokenInvalidError,
    );
  });

  test('[security-t149] the user id is personal data', () => {
    assert.equal(caller.fields.find((f) => f.name === 'userId')?.rule.pii, true);
  });

  test('[security-t150] the act claim names the actor; without one or malformed there is none', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const acting = await hs256({ sub: 'u1', azp: 'web', act: { sub: 'support-7' } });
    assert.equal(
      (await authenticate({ headers: { authorization: `Bearer ${acting}` } })).actorId,
      'support-7',
    );
    for (const act of [undefined, 'support-7', ['x'], { client_id: 'x' }]) {
      const token = await hs256({ sub: 'u1', ...(act === undefined ? {} : { act }) });
      assert.equal(
        (await authenticate({ headers: { authorization: `Bearer ${token}` } })).actorId,
        undefined,
      );
    }
    assert.equal(caller.fields.find((f) => f.name === 'actorId')?.rule.pii, true);
  });

  test('[security-t151] the groups of the token are written only when their claim is named', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    assert.equal(jwtAuth.groupsFromToken(), false, 'the group rules need @LoadPermissions');
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, groupsClaim: 'groups' });
    assert.equal(jwtAuth.groupsFromToken(), true);
    const token = await hs256({ sub: 'u1', groups: ['sales', 'hr'] });
    testMatch.same((await authenticate({ headers: { authorization: `Bearer ${token}` } })).groups, [
      'sales',
      'hr',
    ]);
  });

  test('[security-t420] the tenant comes from the claim that is named; a claim that is no single text is refused', async () => {
    const bearer = async (claims: Record<string, unknown>): ReturnType<typeof authenticate> =>
      authenticate({
        headers: { authorization: `Bearer ${await hs256({ sub: 'u1', ...claims })}` },
      });
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    assert.equal((await bearer({ org_id: 'acme' })).tenantId, undefined);
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, tenantClaim: 'org_id' });
    assert.equal((await bearer({ org_id: 'acme' })).tenantId, 'acme');
    assert.equal((await bearer({ org_id: ['acme'] })).tenantId, 'acme');
    assert.equal((await bearer({})).tenantId, undefined);
    for (const wrong of [['acme', 'globex'], [], { acme: {} }, 7, '']) {
      await assert.rejects(bearer({ org_id: wrong }), TokenInvalidError);
    }
  });

  test('[security-t423] a renewed token without the tenant claim clears the tenant of the one before', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, tenantClaim: 'org_id' });
    const tokens = [await hs256({ sub: 'u1', org_id: 'acme' }), await hs256({ sub: 'u1' })];
    const seen = await asl.run('ws', async () => {
      const tenants: (string | undefined)[] = [];
      for (const token of tokens) {
        const ctx = new HandlerContext({
          context: 'ws',
          host: Probe,
          member: 'probe',
          raw: undefined,
        });
        ctx.setLocal(CALL_REQUEST, { query: {}, headers: { authorization: `Bearer ${token}` } });
        await registry.get(Authenticate).invoke(ctx, undefined);
        tenants.push(caller.tenantId);
      }
      return tenants;
    });
    testMatch.same(seen, ['acme', undefined]);
  });

  test('[security-t232] the permissions and roles never come from the token, its groups only when their claim is named', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const token = await hs256({
      sub: 'u1',
      permissions: ['report:delete'],
      roles: ['admin'],
      groups: ['finance'],
      scope: 'report:delete',
    });
    testMatch.like(await authenticate({ headers: { authorization: `Bearer ${token}` } }), {
      ok: true,
      userId: 'u1',
      permissions: undefined,
      roles: undefined,
      groups: undefined,
    });
  });

  test('[security-t152] a WebSocket message is authenticated from the upgrade header, never the query', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const token = await hs256({ sub: 'u1' });
    const header = await authenticate({ headers: { authorization: `Bearer ${token}` } }, 'ws');
    testMatch.like(header, { ok: true, scheme: 'jwt', userId: 'u1' });
    const query = { '--authorization': `Bearer ${token}` };
    assert.equal((await authenticate({ query }, 'ws')).ok, false);
  });

  test('[security-t153] a gRPC call and a broker message are authenticated from their metadata and headers', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const headers = { authorization: `Bearer ${await hs256({ sub: 'u1' })}` };
    for (const kind of ['grpc', 'event']) {
      testMatch.like(await authenticate({ headers }, kind), { ok: true, userId: 'u1' });
    }
  });

  test('[security-t219] a renewed token replaces the session, actor, user, client and groups of the one before', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, groupsClaim: 'groups' });
    const first = await hs256({
      sub: 'u1',
      azp: 'web',
      sid: 's1',
      act: { sub: 'support-7' },
      groups: ['admins'],
    });
    // The abuse case: the renewed token is of a session without impersonation or groups; nothing of
    // the first one may stay in the connection's context.
    const renewed = await hs256({ sub: 'u2' });
    const seen = await asl.run('ws', async () => {
      const verify = async (token: string): Promise<HandlerContext> => {
        const ctx = new HandlerContext({
          context: 'ws',
          host: Probe,
          member: 'probe',
          raw: undefined,
        });
        ctx.setLocal(CALL_REQUEST, { query: {}, headers: { authorization: `Bearer ${token}` } });
        await registry.get(Authenticate).invoke(ctx, undefined);
        return ctx;
      };
      await verify(first);
      assert.equal(caller.sessionId, 's1');
      const ctx = await verify(renewed);
      return {
        groups: ctx.find(GROUPS),
        userId: caller.userId,
        clientId: caller.clientId,
        sessionId: caller.sessionId,
        actorId: caller.actorId,
      };
    });
    testMatch.same(seen, {
      groups: [],
      userId: 'u2',
      clientId: undefined,
      sessionId: undefined,
      actorId: undefined,
    });
  });

  test('[security-t154] a token that expired while the connection is open fails the next message', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, clockToleranceSeconds: 0 });
    const token = await hs256({ sub: 'u1', exp: Math.floor(Date.now() / 1000) - 1 });
    await assert.rejects(
      authenticate({ headers: { authorization: `Bearer ${token}` } }, 'ws'),
      TokenExpiredError,
    );
  });
});

describe('always-on token checks', () => {
  const key = new TextEncoder().encode(SECRET);

  test('[security-t155] the type, a required exp, a future iat and an unknown crit fail', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const idToken = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setExpirationTime('1h')
      .sign(key);
    await assert.rejects(jwtAuth.verify(idToken), TokenInvalidError);
    const long = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'application/AT+JWT' })
      .setExpirationTime('1h')
      .sign(key);
    assert.equal((await jwtAuth.verify(long)).sub, 'u1');
    const noExp = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .sign(key);
    await assert.rejects(jwtAuth.verify(noExp), TokenInvalidError);
    const future = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .setIssuedAt(Math.floor(Date.now() / 1000) + 600)
      .setExpirationTime('1h')
      .sign(key);
    await assert.rejects(jwtAuth.verify(future), TokenInvalidError);
    // jose refuses to sign an unknown crit, so the token is put together by hand.
    const part = (v: object): string => Buffer.from(JSON.stringify(v)).toString('base64url');
    const body = `${part({ alg: 'HS256', typ: 'at+jwt', crit: ['x-unknown'], 'x-unknown': 1 })}.${part({ sub: 'u1', iss: ISS, aud: AUD, exp: Math.floor(Date.now() / 1000) + 3600 })}`;
    const crit = `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`;
    await assert.rejects(jwtAuth.verify(crit), TokenInvalidError);
  });

  test('[security-t156] an empty type list accepts any type', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, types: [] });
    const idToken = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setExpirationTime('1h')
      .sign(key);
    assert.equal((await jwtAuth.verify(idToken)).sub, 'u1');
  });

  test('[security-t157] a revoked session or token fails: a provider built on it answers', async () => {
    class RevokingProvider extends JwtSecurityProvider {
      static override create(name?: string): JwtSecuritySetup<RevokingProvider> {
        return new JwtSecuritySetup(
          name,
          (o: Readonly<JwtSecuritySetupOptions>, n: string | undefined) =>
            new RevokingProvider(n, o, 'revoking'),
        );
      }
      override isSessionRevoked(sid: string): boolean {
        return sid === 's-old';
      }
      override isTokenRevoked(jti: string): Promise<boolean> {
        return Promise.resolve(jti === 't-old');
      }
    }
    provider.$testClear('security');
    jwtAuth = RevokingProvider.create()
      .jwt({ ...TRUST, secret: SECRET })
      .attach();
    assert.equal(jwtAuth.tech, 'revoking');
    assert.equal(
      (await jwtAuth.verify(await hs256({ sub: 'u1', sid: 's1', jti: 't1' }))).sub,
      'u1',
    );
    await assert.rejects(
      jwtAuth.verify(await hs256({ sub: 'u1', sid: 's-old' })),
      testMatch.error({
        params: { claim: 'sid' },
      }),
    );
    await assert.rejects(
      jwtAuth.verify(await hs256({ sub: 'u1', jti: 't-old' })),
      TokenRevokedError,
    );
  });

  test('[security-t430] a session or token the hub revoked fails, whatever the provider answers itself', async () => {
    onTestFinished(() => {
      revocations.$testReset();
    });
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const token = await hs256({ sub: 'u1', sid: 's-hub', jti: 't-hub' });
    assert.equal((await jwtAuth.verify(token)).sub, 'u1');
    const until = new Date(Date.now() + 3_600_000).toISOString();
    await revocations.$testApply({ kind: 'token', id: 't-hub', until });
    await assert.rejects(jwtAuth.verify(token), testMatch.error({ params: { claim: 'jti' } }));
    await revocations.$testApply({ kind: 'session', id: 's-hub', until });
    await assert.rejects(jwtAuth.verify(token), testMatch.error({ params: { claim: 'sid' } }));
  });
});

describe('the key set kept and refreshed', () => {
  let jwk: jose.JWK;
  let privateKey: CryptoKey;
  let mode: 'ok' | 'status' | 'text' | 'hang' | 'slow' = 'ok';
  let hits = 0;
  /** Keys the set serves besides `k1`. */
  let more: jose.JWK[] = [];
  const server = vitestKit.useHttpServer(() => {
    hits += 1;
    if (mode === 'status') {
      return { status: 500, body: 'down' };
    }
    if (mode === 'hang') {
      return new Promise<never>(() => undefined);
    }
    if (mode === 'slow') {
      // Longer than a verification waits for a refresh while the kept set is usable.
      return testTool.settle(900).then(() => ({ body: { keys: [jwk, ...more] } }));
    }
    return mode === 'text'
      ? { headers: { 'content-type': 'application/json' }, body: 'not json' }
      : { body: { keys: [jwk, ...more] } };
  });

  beforeAll(async () => {
    const pair = await jose.generateKeyPair('RS256');
    privateKey = pair.privateKey;
    jwk = { ...(await jose.exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256' };
  });

  afterEach(() => {
    mode = 'ok';
    hits = 0;
    more = [];
  });

  const token = (): Promise<string> =>
    new jose.SignJWT({ sub: 'u3', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);

  test('[security-t158] a key set answered with another status or no JSON is a ServiceUnavailableError', async () => {
    mode = 'status';
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${server().url}/status` });
    await assert.rejects(jwtAuth.verify(await token()), ServiceUnavailableError);
    mode = 'text';
    jwtAuth.settings.configure({ jwksUrl: `${server().url}/text` });
    await assert.rejects(jwtAuth.verify(await token()), ServiceUnavailableError);
  });

  test('[security-t159] while a refresh fails the last good set is used, and failed refreshes back off', async () => {
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: `${server().url}/stale`,
      jwksCacheMaxAgeMs: 1,
    });
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    assert.equal(hits, 1);
    mode = 'status';
    await testTool.settle(5);
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    assert.equal(hits, 2);
    // Backing off: no fetch for a while, the kept set still answers.
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    assert.equal(hits, 2);
  });

  test('[security-t304] while the identity provider hangs, a usable set answers soon, not after the time limit', async () => {
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: `${server().url}/hanging`,
      jwksCacheMaxAgeMs: 1,
      jwksTimeoutMs: 3000,
    });
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    mode = 'hang';
    await testTool.settle(5);
    const startedAt = performance.now();
    const tokens = await Promise.all([token(), token(), token()]);
    await Promise.all(tokens.map((t) => jwtAuth.verify(t)));
    assert.ok(performance.now() - startedAt < 1500);
    // The fetch still runs, and has had its wait: nobody waits for it again.
    const again = performance.now();
    await jwtAuth.verify(await token());
    assert.ok(performance.now() - again < 200);
    assert.equal(hits, 2);
  });

  test('[security-t160] only one fetch runs at a time; past the stale period it is a ServiceUnavailableError', async () => {
    mode = 'status';
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${server().url}/flight` });
    const tokens = await Promise.all([token(), token(), token()]);
    const results = await Promise.allSettled(tokens.map((t) => jwtAuth.verify(t)));
    assert.equal(hits, 1);
    for (const result of results) {
      assert.ok(
        (result.status === 'rejected' ? result.reason : undefined) instanceof
          ServiceUnavailableError,
      );
    }
    mode = 'ok';
    jwtAuth.settings.configure({
      jwksUrl: `${server().url}/expired`,
      jwksCacheMaxAgeMs: 1,
      jwksStaleMaxAgeMs: 1,
    });
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    mode = 'status';
    await testTool.settle(5);
    await assert.rejects(jwtAuth.verify(await token()), ServiceUnavailableError);
  });
  test('[security-t161] a new kid while the key set cannot be fetched is a KeySetUnavailableError (503), not 401', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    onTestFinished(() => {
      vi.useRealTimers();
    });
    const rotated = await jose.generateKeyPair('RS256');
    const newToken = (): Promise<string> =>
      new jose.SignJWT({ sub: 'u4', iss: ISS, aud: AUD })
        .setProtectedHeader({ alg: 'RS256', kid: 'k2', typ: 'at+jwt' })
        .setExpirationTime('1h')
        .sign(rotated.privateKey);
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${server().url}/rotation` });
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    // Fetched just now: a kid it lacks is the token's fault.
    await assert.rejects(jwtAuth.verify(await newToken()), TokenInvalidError);
    mode = 'status';
    vi.setSystemTime(Date.now() + 31_000);
    await assert.rejects(jwtAuth.verify(await newToken()), KeySetUnavailableError);
    // Backing off, the kept set still answers its own keys; the new one stays unknown, still 503.
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    await assert.rejects(jwtAuth.verify(await newToken()), KeySetUnavailableError);
    mode = 'ok';
    more = [{ ...(await jose.exportJWK(rotated.publicKey)), kid: 'k2', alg: 'RS256' }];
    vi.setSystemTime(Date.now() + 2_000);
    assert.equal((await jwtAuth.verify(await newToken())).sub, 'u4');
  });

  test('[security-t320] a new kid while a refresh is under way waits for it: it may bring the key', async () => {
    const rotated = await jose.generateKeyPair('RS256');
    const newToken = await new jose.SignJWT({ sub: 'u4', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k2', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(rotated.privateKey);
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: `${server().url}/slow-rotation`,
      jwksCacheMaxAgeMs: 1,
      jwksTimeoutMs: 3000,
    });
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
    more = [{ ...(await jose.exportJWK(rotated.publicKey)), kid: 'k2', alg: 'RS256' }];
    mode = 'slow';
    await testTool.settle(5);
    // The set was fetched a moment ago, so the cooldown would call the kid unknown (401).
    assert.equal((await jwtAuth.verify(newToken)).sub, 'u4');
    assert.equal(hits, 2);
  });

  test('[security-t162] without SECURITY_JWT_ALGORITHMS a key set takes the asymmetric algorithms, never an HMAC', async () => {
    const pair = await jose.generateKeyPair('PS256');
    // A key without `alg`: the algorithms of the settings decide.
    more = [{ ...(await jose.exportJWK(pair.publicKey)), kid: 'p1' }];
    const pss = await new jose.SignJWT({ sub: 'u5', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'PS256', kid: 'p1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(pair.privateKey);
    const secret = new TextEncoder().encode(SECRET);
    const hmac = await new jose.SignJWT({ sub: 'u6', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', kid: 'p1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(secret);
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${server().url}/algorithms` });
    assert.equal((await jwtAuth.verify(pss)).sub, 'u5');
    await assert.rejects(jwtAuth.verify(hmac), TokenInvalidError);
    jwtAuth.settings.configure({ algorithms: ['RS256'] });
    await assert.rejects(jwtAuth.verify(pss), TokenInvalidError);
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
  });

  test('[security-t237] a key of the set that cannot verify the token (a short RSA key) is a TokenInvalidError, not a 503', async () => {
    // jose makes and signs only with 2048 bits or more: the set serves a short key under the kid of
    // a token signed with a good one, and jose meets it with a TypeError at the verify.
    const { privateKey } = await jose.generateKeyPair('RS256');
    const short = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey;
    more = [{ ...(short.export({ format: 'jwk' }) as jose.JWK), kid: 'weak', alg: 'RS256' }];
    const weak = await new jose.SignJWT({ sub: 'u7', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'weak', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${server().url}/weak` });
    await assert.rejects(jwtAuth.verify(weak), TokenInvalidError);
    assert.equal((await jwtAuth.verify(await token())).sub, 'u3');
  });
});

describe('required trust settings', () => {
  test('[security-t163] without an issuer or an audience it is a ConfigValueError naming the key', async () => {
    jwtAuth.settings.configure({ secret: SECRET, audiences: [AUD] });
    await assert.rejects(jwtAuth.verify(await hs256({ sub: 'u1' })), (e: unknown) => {
      assert.ok(
        ((e) => e instanceof ConfigValueError && e.params['key'] === 'SECURITY_JWT_ISSUERS')(e),
      );
      return true;
    });
    jwtAuth.settings.configure({ issuers: [ISS], audiences: [] });
    await assert.rejects(jwtAuth.verify(await hs256({ sub: 'u1' })), (e: unknown) => {
      assert.ok(
        ((e) => e instanceof ConfigValueError && e.params['key'] === 'SECURITY_JWT_AUDIENCES')(e),
      );
      return true;
    });
  });

  test('[security-t164] a local run may leave them empty', async () => {
    config.load({
      sources: [envSource({ env: { IS_LOCAL: 'true', SECURITY_JWT_SECRET: SECRET } })],
    });
    assert.equal(
      (await jwtAuth.verify(await hs256({ sub: 'u1', iss: 'any', aud: 'any' }))).sub,
      'u1',
    );
  });

  test('[security-t165] a secret shorter than 32 bytes is a ConfigValueError', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: 'short-secret' });
    await assert.rejects(jwtAuth.verify(await hs256({ sub: 'u1' })), (e: unknown) => {
      assert.ok(
        ((e) => e instanceof ConfigValueError && e.params['key'] === 'SECURITY_JWT_SECRET')(e),
      );
      return true;
    });
  });
  test('[security-t238] algorithms that do not fit the key are a ConfigValueError: no HMAC for a key set, only HMACs for a secret', async () => {
    const refused = async (given: string, misfit: string): Promise<void> => {
      await assert.rejects(jwtAuth.verify(given), (e: unknown) => {
        assert.ok(e instanceof ConfigValueError);
        assert.equal(e.params['key'], 'SECURITY_JWT_ALGORITHMS');
        assert.match(String(e.params['problem']), new RegExp(misfit));
        return true;
      });
    };
    const signed = await hs256({ sub: 'u1' });
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, algorithms: ['RS256', 'HS256'] });
    await refused(signed, 'RS256');
    jwtAuth.settings.configure({ algorithms: ['HS256', 'HS512'] });
    assert.equal((await jwtAuth.verify(signed)).sub, 'u1');
    jwtAuth.settings.configure({
      secret: '',
      jwksUrl: 'https://id.leyyo.dev/.well-known/jwks.json',
      algorithms: ['RS256', 'HS256'],
    });
    await refused(signed, 'HS256');
  });

  test('[security-t180] the jwt scheme asks with Bearer', () => {
    assert.equal(jwtAuth.schemes()['jwt']?.challenge?.(), 'Bearer');
  });
});
