import {
  AUTH_CLAIMS,
  AUTH_TOKEN,
  CALL_REQUEST,
  CommonConfig,
  config,
  ConfigValueError,
  DeveloperError,
  GROUPS,
  ServiceUnavailableError,
  type HandlerContext,
} from '@leyyo/core';
import { authSchemes, claimTexts } from '@leyyo/security';
import { caller, CallerSettings } from '@leyyo/caller';
import {
  errors,
  jwtVerify,
  type JWTHeaderParameters,
  type JWTPayload,
  type JWTVerifyGetKey,
} from 'jose';
import { JwtAuthConfig } from './config/jwt-auth.config.ts';
import { TokenExpiredError } from './errors/token-expired.error.ts';
import { TokenInvalidError } from './errors/token-invalid.error.ts';
import { TokenRevokedError } from './errors/token-revoked.error.ts';
import { RemoteKeySet } from './remote-key-set.ts';

/**
 * The shortest HS256 secret accepted (RFC 7518 3.2: a key at least as long as the hash).
 * @see RFC 7518 3.2
 */
const MIN_SECRET_BYTES = 32;

/**
 * The algorithms of a token signed by a key of the key set when `SECURITY_JWT_ALGORITHMS` is
 * empty: the asymmetric ones of JWA, never an HMAC (a public key taken for a secret) or `none`.
 * @see RFC 7518 3.1
 * @see RFC 8037
 */
const KEY_SET_ALGORITHMS: readonly string[] = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
  'Ed25519',
];

/** The algorithms of a token signed with the secret when `SECURITY_JWT_ALGORITHMS` is empty. */
const SECRET_ALGORITHMS: readonly string[] = ['HS256', 'HS384', 'HS512'];

/** Asks whether a verified token was revoked; every method is optional. */
export interface TokenRevocation {
  /** Whether the session (`sid`) was ended, e.g. by a sign-out or an admin. */
  isSessionRevoked?(sessionId: string): boolean | Promise<boolean>;
  /** Whether the token (`jti`) was revoked or, for a single-use token, used already. */
  isTokenRevoked?(tokenId: string): boolean | Promise<boolean>;
}

/** Verifies the JWT of the caller as the callback of `@Authenticate` of `@leyyo/security`. */
export interface JwtAuth {
  /** Settings in code, over `SECURITY_JWT_*`. */
  readonly settings: CallerSettings<JwtAuthConfig>;
  /**
   * Registers the `jwt` scheme of `authSchemes`, once at startup, before handlers are compiled.
   * Calls without the header get 401; a verified token writes `AUTH_CLAIMS`, `AUTH_TOKEN`,
   * `GROUPS` and `caller.userId`, `caller.clientId`, `caller.sessionId`, `caller.actorId`.
   * @throws {DeveloperError} `leyyo.security.auth.scheme-set` when `jwt` is registered.
   */
  install(): void;
  /**
   * The claims of a verified token.
   * Always on: a signature by a key of the key set (by `kid`, never `jku`, `x5u` or `x5c`) or the
   * secret, never `alg: none`, with an algorithm of `algorithms` (when empty: the asymmetric ones
   * for a key set, `HS256`, `HS384`, `HS512` for the secret); `exp` required; `exp`, `nbf` and `iat` within the clock tolerance;
   * the `typ` of `types`; unknown `crit` headers refused; the revocation when set.
   * @throws {TokenExpiredError} for an expired token.
   * @throws {TokenRevokedError} for a revoked session or token.
   * @throws {TokenInvalidError} for any other token that cannot be accepted.
   * @throws {ServiceUnavailableError} when the key set cannot be fetched or read and no usable
   * copy is kept (a status other than 200, no JSON, no key set, a network error, the time limit).
   * @throws {DeveloperError} `leyyo.security.jwt.no-key` without a key,
   * `leyyo.security.jwt.invalid-jwks-url` for a malformed key set URL.
   * @throws {ConfigValueError} without an issuer (`SECURITY_JWT_ISSUERS`) or an audience
   * (`SECURITY_JWT_AUDIENCES`) outside a local run (`IS_LOCAL`), or for a secret
   * (`SECURITY_JWT_SECRET`) shorter than 32 bytes.
   * @see RFC 7515
   * @see RFC 7517
   */
  verify(token: string): Promise<JWTPayload>;
  /**
   * Asks the revocation of every verified token, once at startup: a token whose `sid` or `jti`
   * is revoked fails with `TokenRevokedError`. A token without the claim is not asked.
   * @throws {DeveloperError} `leyyo.security.jwt.revocation-set` when one is set.
   */
  useRevocation(revocation: TokenRevocation): void;
  /** Drops the revocation. Only for tests. */
  $testReset(): void;
  /**
   * The token of an authorization header value (`Bearer <token>`), or `undefined`.
   * @see RFC 6750
   */
  tokenOf(header: string | undefined): string | undefined;
}

class JwtAuthImpl implements JwtAuth {
  readonly settings = new CallerSettings(JwtAuthConfig);
  private readonly _keySets = new Map<string, JWTVerifyGetKey>();
  private _revocation: TokenRevocation | undefined;

  install(): void {
    authSchemes.register('jwt', {
      extract: (ctx) => this._extract(ctx),
      verify: (token, ctx) => this._authenticate(token, ctx),
    });
  }

  async verify(token: string): Promise<JWTPayload> {
    const settings = this._required();
    let payload: JWTPayload;
    let header: JWTHeaderParameters;
    try {
      const keySet = this._keySet(settings);
      const options = {
        clockTolerance: settings.clockToleranceSeconds,
        requiredClaims: ['exp'],
        // Empty only on a local run (`_required`): any issuer and any audience.
        ...(settings.issuers.length === 0 ? {} : { issuer: settings.issuers }),
        ...(settings.audiences.length === 0 ? {} : { audience: settings.audiences }),
        algorithms: [
          ...(settings.algorithms.length > 0
            ? settings.algorithms
            : keySet === undefined
              ? SECRET_ALGORITHMS
              : KEY_SET_ALGORITHMS),
        ],
      };
      const result =
        keySet === undefined
          ? await jwtVerify(token, new TextEncoder().encode(settings.secret), options)
          : await jwtVerify(token, keySet, options);
      payload = result.payload;
      header = result.protectedHeader;
    } catch (e) {
      throw this._failure(e);
    }
    this._checkType(header, settings);
    if (
      typeof payload.iat === 'number' &&
      payload.iat > Date.now() / 1000 + settings.clockToleranceSeconds
    ) {
      throw new TokenInvalidError('Issued in the future', { iat: payload.iat });
    }
    const client = this._text(payload['azp']) ?? this._text(payload['client_id']);
    if (
      settings.allowedClients.length > 0 &&
      (client === undefined || !settings.allowedClients.includes(client))
    ) {
      throw new TokenInvalidError('Client not allowed', { clientId: client });
    }
    await this._checkRevocation(payload);
    return payload;
  }

  useRevocation(revocation: TokenRevocation): void {
    if (this._revocation !== undefined) {
      throw new DeveloperError(
        'leyyo.security.jwt.revocation-set',
        'jwtAuth.useRevocation is set already',
        {
          hint: 'One revocation answers for every token, so two packages cannot disagree.',
          fix: 'Keep one jwtAuth.useRevocation(...), in the startup code or in one package.',
        },
      );
    }
    this._revocation = revocation;
  }

  $testReset(): void {
    this._revocation = undefined;
  }

  tokenOf(header: string | undefined): string | undefined {
    const scheme = this.settings.current?.scheme.toLowerCase() ?? 'bearer';
    const [given, token, ...rest] = (header ?? '').trim().split(/\s+/);
    return given?.toLowerCase() === scheme && token !== undefined && rest.length === 0
      ? token
      : undefined;
  }

  /**
   * The token of the call's request (`CALL_REQUEST`: an HTTP request, or the upgrade request of a
   * WebSocket message), or `undefined` without one (or when the scheme is off).
   */
  private _extract(ctx: HandlerContext): string | undefined {
    const settings = this.settings.current;
    const request = ctx.find(CALL_REQUEST);
    if (settings === undefined || request === undefined) {
      return undefined;
    }
    // Only the headers: a token in the query (`?--authorization=`) ends up in access logs.
    return this.tokenOf(request.headers[settings.header.toLowerCase()]);
  }

  private async _authenticate(token: string, ctx: HandlerContext): Promise<void> {
    const settings = this._required();
    const claims = await this.verify(token);
    ctx.set(AUTH_CLAIMS, claims);
    ctx.set(AUTH_TOKEN, token);
    // Groups come with the permissions by default; a token's groups only when the claim is named.
    if (settings.groupsClaim !== '') {
      ctx.set(GROUPS, claimTexts.of(claims[settings.groupsClaim]));
    }
    const user = this._text(claims.sub);
    const client = this._text(claims['azp']) ?? this._text(claims['client_id']);
    const session = this._text(claims['sid']);
    if (user !== undefined) {
      caller.set('userId', user);
    }
    if (client !== undefined) {
      caller.set('clientId', client);
    }
    if (session !== undefined) {
      caller.set('sessionId', session);
    }
    const actor = this._actorOf(claims['act']);
    if (actor !== undefined) {
      caller.set('actorId', actor);
    }
  }

  /** The `typ` header is one of `types`, compared without `application/` and case. */
  private _checkType(header: JWTHeaderParameters, settings: Readonly<JwtAuthConfig>): void {
    if (settings.types.length === 0) {
      return;
    }
    const plain = (t: string): string => t.toLowerCase().replace(/^application\//, '');
    const given = typeof header.typ === 'string' ? plain(header.typ) : undefined;
    if (given === undefined || !settings.types.some((t) => plain(t) === given)) {
      throw new TokenInvalidError('Token type not accepted', { typ: header.typ });
    }
  }

  private async _checkRevocation(payload: JWTPayload): Promise<void> {
    const revocation = this._revocation;
    if (revocation === undefined) {
      return;
    }
    const session = this._text(payload['sid']);
    if (session !== undefined && (await revocation.isSessionRevoked?.(session)) === true) {
      throw new TokenRevokedError({ claim: 'sid' });
    }
    const id = this._text(payload.jti);
    if (id !== undefined && (await revocation.isTokenRevoked?.(id)) === true) {
      throw new TokenRevokedError({ claim: 'jti' });
    }
  }

  /**
   * The `sub` of an `act` claim (RFC 8693): the party acting for the user; the outermost one.
   * @see RFC 8693
   */
  private _actorOf(act: unknown): string | undefined {
    if (typeof act !== 'object' || act === null || Array.isArray(act)) {
      return undefined;
    }
    return this._text((act as Record<string, unknown>)['sub']);
  }

  private _required(): Readonly<JwtAuthConfig> {
    const settings = this.settings.current;
    if (settings === undefined) {
      throw new TokenInvalidError('Authentication is off');
    }
    if (settings.jwksUrl === '' && settings.secret === '') {
      throw new DeveloperError(
        'leyyo.security.jwt.no-key',
        'SECURITY_JWT_JWKS_URL or SECURITY_JWT_SECRET is needed to verify tokens',
        {
          hint: 'A token is trusted only when its signature is checked, against the key set of the identity provider (RS256, ES256, ...) or a shared secret (HS256).',
          fix: 'Set SECURITY_JWT_JWKS_URL to the JWKS endpoint of the identity provider (its /.well-known/jwks.json), or SECURITY_JWT_SECRET for HS256 tokens.',
        },
      );
    }
    this._checkTrust(settings);
    return settings;
  }

  /**
   * Outside a local run (`IS_LOCAL`) a token must name an accepted issuer and audience, or a token
   * of any issuer, or one made for another service, would be taken; a shared secret is at least
   * 32 bytes, so it cannot be guessed.
   */
  private _checkTrust(settings: Readonly<JwtAuthConfig>): void {
    const isLocal = config.isLoaded && config.get(CommonConfig).isLocal;
    for (const [key, list] of [
      ['SECURITY_JWT_ISSUERS', settings.issuers],
      ['SECURITY_JWT_AUDIENCES', settings.audiences],
    ] as const) {
      if (!isLocal && list.length === 0) {
        throw new ConfigValueError({
          key,
          problem: 'is empty, so any value would be accepted',
          hint: 'Without it a token of any issuer, or one made for another service, would be taken (token substitution); only a local run (IS_LOCAL=true) may leave it empty.',
          fix: `Set ${key} to the accepted values, separated by ;, or jwtAuth.settings.configure({ ... }) in code.`,
        });
      }
    }
    if (
      settings.secret !== '' &&
      new TextEncoder().encode(settings.secret).length < MIN_SECRET_BYTES
    ) {
      throw new ConfigValueError({
        key: 'SECURITY_JWT_SECRET',
        problem: `is shorter than ${String(MIN_SECRET_BYTES)} bytes`,
        hint: 'A short HS256 secret can be guessed offline from one token, and then anyone can sign tokens.',
        fix: 'Set SECURITY_JWT_SECRET to a random value of at least 32 bytes (openssl rand -base64 48).',
      });
    }
  }

  private _keySet(settings: Readonly<JwtAuthConfig>): JWTVerifyGetKey | undefined {
    if (settings.jwksUrl === '') {
      return undefined;
    }
    const key = [
      settings.jwksUrl,
      settings.jwksTimeoutMs,
      settings.jwksCacheMaxAgeMs,
      settings.jwksStaleMaxAgeMs,
    ].join(' ');
    let keySet = this._keySets.get(key);
    if (keySet === undefined) {
      if (!URL.canParse(settings.jwksUrl)) {
        throw new DeveloperError('leyyo.security.jwt.invalid-jwks-url', {
          jwksUrl: settings.jwksUrl,
          hint: 'The key set is fetched from SECURITY_JWT_JWKS_URL, so it must be an absolute URL.',
          fix: 'Set SECURITY_JWT_JWKS_URL to the full address of the key set, with its scheme and host: https://<identity provider>/.well-known/jwks.json.',
        });
      }
      keySet = new RemoteKeySet(new URL(settings.jwksUrl), {
        timeoutMs: settings.jwksTimeoutMs,
        cacheMaxAgeMs: settings.jwksCacheMaxAgeMs,
        staleMaxAgeMs: settings.jwksStaleMaxAgeMs,
      }).getKey;
      this._keySets.set(key, keySet);
    }
    return keySet;
  }

  private _failure(e: unknown): unknown {
    // The key set of RemoteKeySet could not be fetched or read: 503, never the token's fault.
    if (e instanceof DeveloperError || e instanceof ServiceUnavailableError) {
      return e;
    }
    if (e instanceof errors.JWTExpired) {
      return TokenExpiredError.from(e);
    }
    if (
      e instanceof errors.JWKSTimeout ||
      e instanceof errors.JWKSInvalid ||
      !(e instanceof errors.JOSEError)
    ) {
      // The key set could not be fetched or read: the identity provider is not reachable.
      return ServiceUnavailableError.from(e);
    }
    return TokenInvalidError.from(e);
  }

  private _text(value: unknown): string | undefined {
    return typeof value === 'string' && value !== '' ? value : undefined;
  }
}

/** The JWT authentication of the service: `jwtAuth.install()` once at startup. */
export const jwtAuth: JwtAuth = new JwtAuthImpl();
