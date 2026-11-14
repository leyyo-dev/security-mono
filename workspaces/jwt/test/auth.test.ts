import { createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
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
  registry,
  ServiceUnavailableError,
} from '@leyyo/core';
import { caller } from '@leyyo/caller';
import { Authenticate } from '@leyyo/security';
import {
  JwtAuthConfig,
  jose,
  jwtAuth,
  TokenExpiredError,
  TokenInvalidError,
  TokenRevokedError,
} from '@leyyo/security-jwt';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const SECRET = 'a-test-secret-of-at-least-32-bytes!!';
const ISS = 'https://id.leyyo.net';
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
  scheme: string | undefined;
  token: string | undefined;
  userId: string | undefined;
  clientId: string | undefined;
  sessionId: string | undefined;
  actorId: string | undefined;
}> {
  return asl.run(kind, async () => {
    const ctx = new HandlerContext({
      context: kind,
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, { query: {}, headers: {}, ...given });
    const ok = await registry.get(Authenticate).invoke(ctx, undefined);
    return {
      ok,
      claims: ctx.find(AUTH_CLAIMS),
      groups: ctx.find(GROUPS),
      scheme: ctx.find(AUTH_SCHEME),
      token: ctx.find(AUTH_TOKEN),
      userId: caller.userId,
      clientId: caller.clientId,
      sessionId: caller.sessionId,
      actorId: caller.actorId,
    };
  });
}

jwtAuth.install();

afterEach(() => {
  config.$testReset();
  jwtAuth.settings.$testReset();
  jwtAuth.$testReset();
});

describe('[1.1] jwtAuth.tokenOf', () => {
  it('[1.1.1] takes the token of the scheme, in any case', () => {
    expect(jwtAuth.tokenOf('Bearer abc')).toBe('abc');
    expect(jwtAuth.tokenOf('bearer  abc ')).toBe('abc');
    expect(jwtAuth.tokenOf('Basic abc')).toBeUndefined();
    expect(jwtAuth.tokenOf('Bearer a b')).toBeUndefined();
    expect(jwtAuth.tokenOf(undefined)).toBeUndefined();
  });
});

describe('[1.2] jwtAuth.verify with a secret', () => {
  it('[1.2.1] gives the claims of a valid token', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    expect((await jwtAuth.verify(await hs256({ sub: 'u1' }))).sub).toBe('u1');
  });

  it('[1.2.2] an expired token is a TokenExpiredError', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, clockToleranceSeconds: 0 });
    const token = await hs256({ sub: 'u1', exp: Math.floor(Date.now() / 1000) - 60 });
    await expect(jwtAuth.verify(token)).rejects.toBeInstanceOf(TokenExpiredError);
  });

  it('[1.2.3] a wrong signature, issuer, audience or client is a TokenInvalidError', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: 'another-secret-of-at-least-32-bytes!!' });
    await expect(jwtAuth.verify(await hs256({ sub: 'u1' }))).rejects.toBeInstanceOf(
      TokenInvalidError,
    );
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    await expect(jwtAuth.verify(await hs256({ iss: 'https://evil.com' }))).rejects.toBeInstanceOf(
      TokenInvalidError,
    );
    await expect(jwtAuth.verify(await hs256({ aud: 'billing' }))).rejects.toBeInstanceOf(
      TokenInvalidError,
    );
    jwtAuth.settings.configure({ allowedClients: ['web'] });
    await expect(jwtAuth.verify(await hs256({ azp: 'mobile' }))).rejects.toBeInstanceOf(
      TokenInvalidError,
    );
    expect((await jwtAuth.verify(await hs256({ client_id: 'web' })))['client_id']).toBe('web');
  });

  it('[1.2.4] without a key it is a developer error', async () => {
    await expect(jwtAuth.verify('x.y.z')).rejects.toSatisfy(
      (e) => e instanceof DeveloperError && e.code === 'leyyo.security.jwt.no-key',
    );
  });

  it('[1.2.5] takes its settings from SECURITY_JWT_*', async () => {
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
    expect((await jwtAuth.verify(await hs256({ aud: 'b' }))).aud).toBe('b');
    expect(new JwtAuthConfig().header).toBe('Authorization');
  });
});

describe('[1.3] jwtAuth.verify with a key set', () => {
  let server: Server;
  let url: string;
  let privateKey: CryptoKey;

  beforeAll(async () => {
    const pair = await jose.generateKeyPair('RS256');
    privateKey = pair.privateKey;
    const jwk = { ...(await jose.exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256' };
    server = createServer((_req, res) => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    url = `http://127.0.0.1:${String(typeof address === 'object' && address !== null ? address.port : 0)}/jwks`;
  });

  afterAll(() => {
    server.close();
  });

  it('[1.3.1] verifies a token signed by a key of the set', async () => {
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: url, algorithms: ['RS256'] });
    const token = await new jose.SignJWT({ sub: 'u2', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);
    expect((await jwtAuth.verify(token)).sub).toBe('u2');
  });

  it('[1.3.2] an unreachable key set is a ServiceUnavailableError; a malformed URL a developer error', async () => {
    jwtAuth.settings.configure({
      ...TRUST,
      jwksUrl: 'http://127.0.0.1:1/jwks',
      jwksTimeoutMs: 500,
    });
    const token = await new jose.SignJWT({ sub: 'u2', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .sign(privateKey);
    await expect(jwtAuth.verify(token)).rejects.toBeInstanceOf(ServiceUnavailableError);
    jwtAuth.settings.configure({ jwksUrl: 'not a url' });
    await expect(jwtAuth.verify(token)).rejects.toSatisfy(
      (e) => e instanceof DeveloperError && e.code === 'leyyo.security.jwt.invalid-jwks-url',
    );
  });
});

describe('[1.4] @Authenticate', () => {
  it('[1.4.1] a verified token writes the claims, the scheme, the token and the caller', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const token = await hs256({ sub: 'u1', azp: 'web', sid: 's1', groups: ['sales', 'hr'] });
    const result = await authenticate({ headers: { authorization: `Bearer ${token}` } });
    expect(result).toMatchObject({
      ok: true,
      scheme: 'jwt',
      token,
      groups: undefined,
      userId: 'u1',
      clientId: 'web',
      sessionId: 's1',
    });
    expect(result.claims?.['sub']).toBe('u1');
  });

  it('[1.4.2] without the header, or with it off, the answer is no', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    expect((await authenticate({})).ok).toBe(false);
    const token = await hs256({ sub: 'u1' });
    jwtAuth.settings.configure({ isEnabled: false });
    expect((await authenticate({ headers: { authorization: `Bearer ${token}` } })).ok).toBe(false);
  });

  it('[1.4.3] takes the token from the query only when it is allowed', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const query = { '--authorization': `Bearer ${await hs256({ sub: 'u1' })}` };
    expect((await authenticate({ query })).ok).toBe(false);
    jwtAuth.settings.configure({ query: true });
    expect((await authenticate({ query })).ok).toBe(true);
  });

  it('[1.4.4] a token that cannot be accepted fails the call with its error', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    await expect(
      authenticate({ headers: { authorization: 'Bearer not-a-token' } }),
    ).rejects.toBeInstanceOf(TokenInvalidError);
  });

  it('[1.4.5] the user id is personal data', () => {
    expect(caller.fields.find((f) => f.name === 'userId')?.rule.pii).toBe(true);
  });

  it('[1.4.6] the act claim names the actor; without one or malformed there is none', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const acting = await hs256({ sub: 'u1', azp: 'web', act: { sub: 'support-7' } });
    expect((await authenticate({ headers: { authorization: `Bearer ${acting}` } })).actorId).toBe(
      'support-7',
    );
    for (const act of [undefined, 'support-7', ['x'], { client_id: 'x' }]) {
      const token = await hs256({ sub: 'u1', ...(act === undefined ? {} : { act }) });
      expect(
        (await authenticate({ headers: { authorization: `Bearer ${token}` } })).actorId,
      ).toBeUndefined();
    }
    expect(caller.fields.find((f) => f.name === 'actorId')?.rule.pii).toBe(true);
  });

  it('[1.4.7] the groups of the token are written only when their claim is named', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, groupsClaim: 'groups' });
    const token = await hs256({ sub: 'u1', groups: ['sales', 'hr'] });
    expect((await authenticate({ headers: { authorization: `Bearer ${token}` } })).groups).toEqual([
      'sales',
      'hr',
    ]);
  });

  it('[1.4.8] a WebSocket message is authenticated from the upgrade request, header or query', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const token = await hs256({ sub: 'u1' });
    const header = await authenticate({ headers: { authorization: `Bearer ${token}` } }, 'ws');
    expect(header).toMatchObject({ ok: true, scheme: 'jwt', userId: 'u1' });
    const query = { '--authorization': `Bearer ${token}` };
    expect((await authenticate({ query }, 'ws')).ok).toBe(false);
    jwtAuth.settings.configure({ query: true });
    expect((await authenticate({ query }, 'ws')).ok).toBe(true);
  });

  it('[1.4.10] a gRPC call and a broker message are authenticated from their metadata and headers', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const headers = { authorization: `Bearer ${await hs256({ sub: 'u1' })}` };
    for (const kind of ['grpc', 'event']) {
      expect(await authenticate({ headers }, kind)).toMatchObject({ ok: true, userId: 'u1' });
    }
  });

  it('[1.4.9] a token that expired while the connection is open fails the next message', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, clockToleranceSeconds: 0 });
    const token = await hs256({ sub: 'u1', exp: Math.floor(Date.now() / 1000) - 1 });
    await expect(
      authenticate({ headers: { authorization: `Bearer ${token}` } }, 'ws'),
    ).rejects.toBeInstanceOf(TokenExpiredError);
  });
});

describe('[1.5] always-on token checks', () => {
  const key = new TextEncoder().encode(SECRET);

  it('[1.5.1] the type, a required exp, a future iat and an unknown crit fail', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    const idToken = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setExpirationTime('1h')
      .sign(key);
    await expect(jwtAuth.verify(idToken)).rejects.toBeInstanceOf(TokenInvalidError);
    const long = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'application/AT+JWT' })
      .setExpirationTime('1h')
      .sign(key);
    expect((await jwtAuth.verify(long)).sub).toBe('u1');
    const noExp = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .sign(key);
    await expect(jwtAuth.verify(noExp)).rejects.toBeInstanceOf(TokenInvalidError);
    const future = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
      .setIssuedAt(Math.floor(Date.now() / 1000) + 600)
      .setExpirationTime('1h')
      .sign(key);
    await expect(jwtAuth.verify(future)).rejects.toBeInstanceOf(TokenInvalidError);
    // jose refuses to sign an unknown crit, so the token is put together by hand.
    const part = (v: object): string => Buffer.from(JSON.stringify(v)).toString('base64url');
    const body = `${part({ alg: 'HS256', typ: 'at+jwt', crit: ['x-unknown'], 'x-unknown': 1 })}.${part({ sub: 'u1', iss: ISS, aud: AUD, exp: Math.floor(Date.now() / 1000) + 3600 })}`;
    const crit = `${body}.${createHmac('sha256', SECRET).update(body).digest('base64url')}`;
    await expect(jwtAuth.verify(crit)).rejects.toBeInstanceOf(TokenInvalidError);
  });

  it('[1.5.2] an empty type list accepts any type', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET, types: [] });
    const idToken = await new jose.SignJWT({ sub: 'u1', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
      .setExpirationTime('1h')
      .sign(key);
    expect((await jwtAuth.verify(idToken)).sub).toBe('u1');
  });

  it('[1.5.3] a revoked session or token fails; the revocation is set once', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: SECRET });
    jwtAuth.useRevocation({
      isSessionRevoked: (sid) => sid === 's-old',
      isTokenRevoked: (jti) => Promise.resolve(jti === 't-old'),
    });
    expect((await jwtAuth.verify(await hs256({ sub: 'u1', sid: 's1', jti: 't1' }))).sub).toBe('u1');
    await expect(jwtAuth.verify(await hs256({ sub: 'u1', sid: 's-old' }))).rejects.toMatchObject({
      params: { claim: 'sid' },
    });
    await expect(jwtAuth.verify(await hs256({ sub: 'u1', jti: 't-old' }))).rejects.toBeInstanceOf(
      TokenRevokedError,
    );
    expect(() => {
      jwtAuth.useRevocation({});
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.jwt.revocation-set' }) as DeveloperError,
    );
  });
});

describe('[1.6] the key set kept and refreshed', () => {
  let server: Server;
  let base: string;
  let privateKey: CryptoKey;
  let mode: 'ok' | 'status' | 'text' = 'ok';
  let hits = 0;

  beforeAll(async () => {
    const pair = await jose.generateKeyPair('RS256');
    privateKey = pair.privateKey;
    const jwk = { ...(await jose.exportJWK(pair.publicKey)), kid: 'k1', alg: 'RS256' };
    server = createServer((_req, res) => {
      hits += 1;
      if (mode === 'status') {
        res.statusCode = 500;
        res.end('down');
        return;
      }
      res.setHeader('Content-Type', 'application/json');
      res.end(mode === 'text' ? 'not json' : JSON.stringify({ keys: [jwk] }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    base = `http://127.0.0.1:${String(typeof address === 'object' && address !== null ? address.port : 0)}`;
  });

  afterEach(() => {
    mode = 'ok';
    hits = 0;
  });

  afterAll(() => {
    server.close();
  });

  const token = (): Promise<string> =>
    new jose.SignJWT({ sub: 'u3', iss: ISS, aud: AUD })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1', typ: 'at+jwt' })
      .setExpirationTime('1h')
      .sign(privateKey);
  const pause = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      setTimeout(resolve, ms);
    });

  it('[1.6.1] a key set answered with another status or no JSON is a ServiceUnavailableError', async () => {
    mode = 'status';
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${base}/status` });
    await expect(jwtAuth.verify(await token())).rejects.toBeInstanceOf(ServiceUnavailableError);
    mode = 'text';
    jwtAuth.settings.configure({ jwksUrl: `${base}/text` });
    await expect(jwtAuth.verify(await token())).rejects.toBeInstanceOf(ServiceUnavailableError);
  });

  it('[1.6.2] while a refresh fails the last good set is used, and failed refreshes back off', async () => {
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${base}/stale`, jwksCacheMaxAgeMs: 1 });
    expect((await jwtAuth.verify(await token())).sub).toBe('u3');
    expect(hits).toBe(1);
    mode = 'status';
    await pause(5);
    expect((await jwtAuth.verify(await token())).sub).toBe('u3');
    expect(hits).toBe(2);
    // Backing off: no fetch for a while, the kept set still answers.
    expect((await jwtAuth.verify(await token())).sub).toBe('u3');
    expect(hits).toBe(2);
  });

  it('[1.6.3] only one fetch runs at a time; past the stale period it is a ServiceUnavailableError', async () => {
    mode = 'status';
    jwtAuth.settings.configure({ ...TRUST, jwksUrl: `${base}/flight` });
    const tokens = await Promise.all([token(), token(), token()]);
    const results = await Promise.allSettled(tokens.map((t) => jwtAuth.verify(t)));
    expect(hits).toBe(1);
    for (const result of results) {
      expect(result.status === 'rejected' ? result.reason : undefined).toBeInstanceOf(
        ServiceUnavailableError,
      );
    }
    mode = 'ok';
    jwtAuth.settings.configure({
      jwksUrl: `${base}/expired`,
      jwksCacheMaxAgeMs: 1,
      jwksStaleMaxAgeMs: 1,
    });
    expect((await jwtAuth.verify(await token())).sub).toBe('u3');
    mode = 'status';
    await pause(5);
    await expect(jwtAuth.verify(await token())).rejects.toBeInstanceOf(ServiceUnavailableError);
  });
});

describe('[1.7] required trust settings', () => {
  it('[1.7.1] without an issuer or an audience it is a ConfigValueError naming the key', async () => {
    jwtAuth.settings.configure({ secret: SECRET, audiences: [AUD] });
    await expect(jwtAuth.verify(await hs256({ sub: 'u1' }))).rejects.toSatisfy(
      (e) => e instanceof ConfigValueError && e.params['key'] === 'SECURITY_JWT_ISSUERS',
    );
    jwtAuth.settings.configure({ issuers: [ISS], audiences: [] });
    await expect(jwtAuth.verify(await hs256({ sub: 'u1' }))).rejects.toSatisfy(
      (e) => e instanceof ConfigValueError && e.params['key'] === 'SECURITY_JWT_AUDIENCES',
    );
  });

  it('[1.7.2] a local run may leave them empty', async () => {
    config.load({
      sources: [envSource({ env: { IS_LOCAL: 'true', SECURITY_JWT_SECRET: SECRET } })],
    });
    expect((await jwtAuth.verify(await hs256({ sub: 'u1', iss: 'any', aud: 'any' }))).sub).toBe(
      'u1',
    );
  });

  it('[1.7.3] a secret shorter than 32 bytes is a ConfigValueError', async () => {
    jwtAuth.settings.configure({ ...TRUST, secret: 'short-secret' });
    await expect(jwtAuth.verify(await hs256({ sub: 'u1' }))).rejects.toSatisfy(
      (e) => e instanceof ConfigValueError && e.params['key'] === 'SECURITY_JWT_SECRET',
    );
  });
});
