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
  type ProviderFactory,
  transportPolicy,
} from '@leyyo/core';
import {
  claimTexts,
  revocations,
  SecurityProvider,
  SecuritySetup,
  type AuthScheme,
  type SecuritySetupOptions,
} from '@leyyo/security';
import { callerWriter, CallerSettings } from '@leyyo/caller';
import * as jose from 'jose';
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

/**
 * The settings of the JWT scheme in code (`.jwt(...)`), over `SECURITY_JWT_*`: issuers, audiences,
 * the key set or the secret, ... Code wins over the environment.
 */
export type JwtOptions = Partial<JwtAuthConfig>;

/** The options a JWT security setup collects, by setup method. */
export interface JwtSecuritySetupOptions extends SecuritySetupOptions {
  readonly jwt?: JwtOptions;
}

/**
 * The setup of the JWT security provider: `.jwt(...)`, `.security(...)`, `.attach()`. The setup
 * of a provider built on it (a product's) extends it.
 */
export class JwtSecuritySetup<
  P extends JwtSecurityProvider = JwtSecurityProvider,
  O extends JwtSecuritySetupOptions = JwtSecuritySetupOptions,
> extends SecuritySetup<P, O> {
  /** The settings of the JWT scheme, over `SECURITY_JWT_*`. */
  jwt(options: JwtOptions): this {
    return this.set('jwt', options);
  }
}

/**
 * The security provider with the `jwt` scheme (jose): `@Authenticate` verifies the caller's token
 * (a key set of the identity provider or a shared secret, issuers, audiences, ...) and writes
 * `AUTH_CLAIMS`, `AUTH_TOKEN`, `GROUPS` and `caller.userId`, `caller.clientId`,
 * `caller.sessionId`, `caller.actorId` and, with `tenantClaim`, `caller.tenantId`. Calls without
 * the header get 401. The provider of a product extends it and answers the IAM questions (`loadPermissions`, ...):
 * `JwtSecurityProvider.create().jwt({ issuers: [...] }).security({ defaultSchemes: ['jwt'] }).attach()`.
 */
export class JwtSecurityProvider extends SecurityProvider<typeof jose> {
  readonly native: typeof jose = jose;
  /** The settings in effect: `SECURITY_JWT_*` with the options of `.jwt(...)` on top. */
  readonly settings = new CallerSettings(JwtAuthConfig);
  private readonly _keySets = new Map<string, JWTVerifyGetKey>();

  /** The setup of the JWT security provider. */
  static create(name?: string): JwtSecuritySetup {
    const factory: ProviderFactory<JwtSecurityProvider, JwtSecuritySetupOptions> = (o, n) =>
      new JwtSecurityProvider(n, o);
    return new JwtSecuritySetup(name, factory);
  }

  /**
   * Takes the name and the options of the setup; a provider built on it passes its own
   * technology (`super(name, options, 'acme')`).
   */
  protected constructor(
    name: string | undefined,
    options: Readonly<JwtSecuritySetupOptions>,
    tech = 'jwt',
  ) {
    super(tech, name, options.security);
    if (options.jwt !== undefined) {
      this.settings.configure(options.jwt);
    }
  }

  /**
   * `true` when `groupsClaim` is set: the `jwt` scheme writes `GROUPS` from the token, so the group
   * rules need no `@LoadPermissions` in their chain.
   */
  override groupsFromToken(): boolean {
    return (this.settings.current?.groupsClaim ?? '') !== '';
  }

  /** The `jwt` scheme; a provider built on it adds its own with `{ ...super.schemes(), ... }`. */
  override schemes(): Readonly<Record<string, AuthScheme>> {
    return {
      jwt: {
        extract: (ctx) => this._extract(ctx),
        verify: (token, ctx) => this._authenticate(token, ctx),
        // RFC 6750 3: a bearer token is asked for with `Bearer`.
        challenge: () => 'Bearer',
        document: () => ({ type: 'http', scheme: 'bearer', bearerFormat: 'JWT' }),
      },
    };
  }

  /**
   * Whether the session (`sid`) of a verified token was ended, e.g. by a sign-out or an admin;
   * `false` by default. A provider built on it overrides it (and should cache); a revoked one
   * fails with `TokenRevokedError`. A token without `sid` is not asked. The sessions the central
   * application revokes (`revocations` of `@leyyo/security`) are refused without it.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the default revokes nothing; an override reads it
  isSessionRevoked(_sessionId: string): boolean | Promise<boolean> {
    return false;
  }

  /**
   * Whether the token (`jti`) was revoked or, for a single-use token, used already; `false` by
   * default. A token without `jti` is not asked.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the default revokes nothing; an override reads it
  isTokenRevoked(_tokenId: string): boolean | Promise<boolean> {
    return false;
  }

  /**
   * The claims of a verified token.
   * Always on: a signature by a key of the key set (by `kid`, never `jku`, `x5u` or `x5c`) or the
   * secret, never `alg: none`, with an algorithm of `algorithms` (when empty: the asymmetric ones
   * for a key set, `HS256`, `HS384`, `HS512` for the secret); `exp` required; `exp`, `nbf` and
   * `iat` within the clock tolerance; the `typ` of `types`; unknown `crit` headers refused; the
   * revocation (`isSessionRevoked`, `isTokenRevoked`).
   * @throws {TokenExpiredError} for an expired token.
   * @throws {TokenRevokedError} for a revoked session or token.
   * @throws {TokenInvalidError} for any other token that cannot be accepted.
   * @throws {ServiceUnavailableError} when the key set cannot be fetched or read and no usable
   * copy is kept (a status other than 200, no JSON, no key set, a network error, the time limit).
   * @throws {DeveloperError} `leyyo.security.jwt.no-key` without a key,
   * `leyyo.security.jwt.invalid-jwks-url` for a malformed key set URL,
   * `leyyo.security.jwt.insecure-jwks-url` for an `http://` key set URL off loopback.
   * @throws {ConfigValueError} without an issuer (`SECURITY_JWT_ISSUERS`) or an audience
   * (`SECURITY_JWT_AUDIENCES`) outside a local run (`IS_LOCAL`), for a secret
   * (`SECURITY_JWT_SECRET`) shorter than 32 bytes, or for algorithms (`SECURITY_JWT_ALGORITHMS`)
   * that do not fit the key: an HMAC with a key set, an asymmetric one with a secret.
   * @see RFC 7519 7.2
   * @see RFC 7515
   * @see RFC 7517
   */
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

  /**
   * The token of an authorization header value (`Bearer <token>`), or `undefined`.
   * @see RFC 6750
   */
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
    const tenantId = this._tenantOf(claims, settings.tenantClaim);
    ctx.set(AUTH_CLAIMS, claims);
    ctx.set(AUTH_TOKEN, token);
    // Groups come with the permissions by default; a token's groups only when the claim is named.
    if (settings.groupsClaim !== '') {
      ctx.set(GROUPS, claimTexts.of(claims[settings.groupsClaim]));
    }
    // Every field of the token, also the ones it lacks: a renewed token (a second `auth` of a
    // WebSocket connection, in the context of the first) never keeps a session, an actor, a tenant
    // or a user of the token before it (finding 12b-38).
    callerWriter.identify({
      userId: this._text(claims.sub),
      clientId: this._text(claims['azp']) ?? this._text(claims['client_id']),
      sessionId: this._text(claims['sid']),
      actorId: this._actorOf(claims['act']),
      // Without a claim named, the application may write the tenant itself; it is left alone.
      ...(settings.tenantClaim === '' ? {} : { tenantId }),
    });
  }

  /**
   * The organization of a token: `undefined` without the claim. One that is no single text is
   * refused: taken as none, the call would share the answers of the calls without a tenant.
   */
  private _tenantOf(claims: JWTPayload, name: string): string | undefined {
    const claim = name === '' ? undefined : claims[name];
    if (claim === undefined || claim === null) {
      return undefined;
    }
    const tenant = this._text(Array.isArray(claim) && claim.length === 1 ? claim[0] : claim);
    if (tenant === undefined) {
      throw new TokenInvalidError('Token does not name one tenant', { claim: name });
    }
    return tenant;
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

  /** The revocations of the hub first (in memory), then those the provider answers itself. */
  private async _checkRevocation(payload: JWTPayload): Promise<void> {
    const session = this._text(payload['sid']);
    if (
      session !== undefined &&
      (revocations.isRevoked('session', session) || (await this.isSessionRevoked(session)))
    ) {
      throw new TokenRevokedError({ claim: 'sid' });
    }
    const id = this._text(payload.jti);
    if (
      id !== undefined &&
      (revocations.isRevoked('token', id) || (await this.isTokenRevoked(id)))
    ) {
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
          fix: 'Set SECURITY_JWT_JWKS_URL to the JWKS endpoint of the identity provider (its /.well-known/jwks.json), or SECURITY_JWT_SECRET for HS256 tokens, before the config loads: SECURITY_JWT_* is read once, at load, so a process.env value set later is never seen. In code: JwtSecurityProvider.create().jwt({ jwksUrl }) or .jwt({ secret }).',
        },
      );
    }
    this._checkTrust(settings);
    return settings;
  }

  /**
   * Outside a local run (`IS_LOCAL`) a token must name an accepted issuer and audience, or a token
   * of any issuer, or one made for another service, would be taken; a shared secret is at least
   * 32 bytes, so it cannot be guessed; the accepted algorithms fit the key: asymmetric ones for a
   * key set, HMACs for a secret.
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
          fix: `Set ${key} to the accepted values, separated by ;, or JwtSecurityProvider.create().jwt({ ... }) in code.`,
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
    // A key set holds public keys, a secret signs HMACs: an algorithm of the other kind never
    // verifies, and jose meets it with a TypeError the token cannot help (a 503 before).
    const isKeySet = settings.jwksUrl !== '';
    const fitting = isKeySet ? KEY_SET_ALGORITHMS : SECRET_ALGORITHMS;
    const misfits = settings.algorithms.filter((a) => !fitting.includes(a));
    if (misfits.length > 0) {
      throw new ConfigValueError({
        key: 'SECURITY_JWT_ALGORITHMS',
        problem: `holds ${misfits.join(', ')}, which ${isKeySet ? 'the key set (SECURITY_JWT_JWKS_URL)' : 'the secret (SECURITY_JWT_SECRET)'} cannot verify`,
        hint: isKeySet
          ? 'A key set holds public keys, which verify only asymmetric signatures; an HMAC with a public key taken for its secret is the classic algorithm confusion.'
          : 'A secret verifies only HMAC signatures (HS256, HS384, HS512); a token of another algorithm could never be accepted.',
        fix: `Keep only ${fitting.join(', ')} in SECURITY_JWT_ALGORITHMS, or leave it empty for exactly those.`,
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
        throw new DeveloperError(
          'leyyo.security.jwt.invalid-jwks-url',
          `The JWKS URL is an absolute URL, not ${settings.jwksUrl}`,
          {
            jwksUrl: settings.jwksUrl,
            hint: 'The key set is fetched from SECURITY_JWT_JWKS_URL, so it must be an absolute URL.',
            fix: 'Set SECURITY_JWT_JWKS_URL to the full address of the key set, with its scheme and host: https://<identity provider>/.well-known/jwks.json.',
          },
        );
      }
      const url = new URL(settings.jwksUrl);
      this._checkTransport(url);
      keySet = new RemoteKeySet(url, {
        timeoutMs: settings.jwksTimeoutMs,
        cacheMaxAgeMs: settings.jwksCacheMaxAgeMs,
        staleMaxAgeMs: settings.jwksStaleMaxAgeMs,
      }).getKey;
      this._keySets.set(key, keySet);
    }
    return keySet;
  }

  /**
   * The key set goes over `https://`, off loopback, in every environment: a set fetched in plain
   * text can be swapped on the way, and then anyone signs tokens. There is no exception
   * (`insecure`) for it; a key set on loopback (a local identity provider) may be `http://`. The
   * connection is reported to the transport policy of `@leyyo/core` (common-1660).
   * @throws {DeveloperError} `leyyo.security.jwt.insecure-jwks-url`.
   * @see RFC 7517
   * @see RFC 9325
   */
  private _checkTransport(url: URL): void {
    const isTls = url.protocol === 'https:';
    if (!isTls && !transportPolicy.isLoopback(url.href)) {
      throw new DeveloperError(
        'leyyo.security.jwt.insecure-jwks-url',
        `The JWKS URL must be https:// off loopback, not ${url.protocol}//${url.host}`,
        {
          jwksUrl: `${url.protocol}//${url.host}${url.pathname}`,
          hint: 'The key set decides which tokens are genuine; fetched in plain text it can be swapped on the way, and then anyone can sign tokens. It has no insecure exception.',
          fix: 'Set SECURITY_JWT_JWKS_URL to the https:// address of the key set (https://<identity provider>/.well-known/jwks.json); only a local identity provider on localhost or 127.0.0.1 may use http://.',
        },
      );
    }
    transportPolicy.check({
      kind: 'jwks',
      address: url.href,
      tls: isTls ? 'verified' : 'none',
      hasCredentials: false,
      setting: 'SECURITY_JWT_JWKS_URL',
    });
  }

  private _failure(e: unknown): unknown {
    // The key set of RemoteKeySet could not be fetched or read: 503, never the token's fault.
    if (e instanceof DeveloperError || e instanceof ServiceUnavailableError) {
      return e;
    }
    if (e instanceof errors.JWTExpired) {
      return TokenExpiredError.from(e);
    }
    if (e instanceof errors.JWKSTimeout || e instanceof errors.JWKSInvalid) {
      // The key set could not be fetched or read: the identity provider is not reachable.
      return ServiceUnavailableError.from(e);
    }
    // Any other failure of jwtVerify is about the token (a TypeError of jose for a key that does
    // not fit its algorithm, too): 401, never a 503 that clients retry and alerts count. The
    // failures of fetching the key set come as KeySetUnavailableError, above.
    return TokenInvalidError.from(e);
  }

  private _text(value: unknown): string | undefined {
    return typeof value === 'string' && value !== '' ? value : undefined;
  }
}
