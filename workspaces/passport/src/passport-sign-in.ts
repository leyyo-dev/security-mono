import {
  auditSignal,
  CALL_REQUEST,
  CommonConfig,
  config,
  DeveloperError,
  requestTls,
  token,
  type HandlerContext,
} from '@leyyo/core';
import { HTTP_REQUEST, HTTP_RESPONSE, type HttpRequest } from '@leyyo/common-http';
import { PassportSignInConfig } from './config/passport-sign-in.config.ts';
import { SignInFailedError } from './errors/sign-in-failed.error.ts';
import { SignInUnavailableError } from './errors/sign-in-unavailable.error.ts';
import { signInState, type SignInSession } from './sign-in-state.ts';
import { FQN } from './leyyo/namespace.ts';

/**
 * The request a Passport strategy reads: the fields of an Express request the strategies use,
 * made from the `HttpRequest` of the call.
 */
export interface PassportRequest {
  readonly method: string;
  /** The path with the query, as the client sent it. */
  readonly url: string;
  readonly originalUrl: string;
  readonly path: string;
  readonly query: Readonly<Record<string, string | readonly string[]>>;
  readonly params: Readonly<Record<string, string>>;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: unknown;
  readonly protocol: 'http' | 'https';
  readonly secure: boolean;
  readonly ip: string | undefined;
  readonly connection: { readonly encrypted: boolean; readonly remoteAddress: string | undefined };
  readonly socket: { readonly encrypted: boolean; readonly remoteAddress: string | undefined };
  /** Express's application settings; `trust proxy` is off (a strategy then reads `Host`). */
  readonly app: { get(name: string): unknown };
  /** The session of the strategy: kept in the encrypted state cookie between two requests. */
  readonly session: SignInSession;
  /** A request header, case-insensitive. */
  get(name: string): string | undefined;
  /** A request header, case-insensitive. */
  header(name: string): string | undefined;
}

/**
 * A Passport strategy (`passport-oauth2`, `passport-openidconnect`, `passport-google-oauth20`,
 * ...): an object with `authenticate(req, options)` that ends in one of the actions Passport adds
 * to it (`success`, `fail`, `redirect`, `pass`, `error`). The strategies are used as they are,
 * without Passport itself (`passport.use`, `passport.authenticate`, `express-session`).
 */
export interface PassportStrategy {
  /** The strategy's own name (`oauth2`, `google`); the name it is used under may differ. */
  readonly name?: string;
  authenticate(req: PassportRequest, options?: object): unknown;
}

/** The identity a strategy accepted: written to `FEDERATED_IDENTITY` and answered. */
export interface FederatedIdentity {
  /** The name the strategy is used under (`passportSignIn.use('google', ...)`). */
  readonly strategy: string;
  /** What the verify callback of the strategy gave (`done(null, user, info)`). */
  readonly user: unknown;
  readonly info: unknown;
}

/** How a step of a sign-in ended, when it did not fail. */
export type SignInResult =
  | {
      /** The browser goes to the identity provider (a start), `Location` and the status set. */
      readonly outcome: 'redirect';
      readonly url: string;
      readonly status: number;
    }
  | ({
      /** The callback signed the user in. */
      readonly outcome: 'success';
    } & FederatedIdentity)
  | {
      /** The strategy had nothing to do with the request (`this.pass()`). */
      readonly outcome: 'pass';
    };

/**
 * The settings of the sign-in in code, over `SECURITY_PASSPORT_*`: code wins over the environment.
 */
export type PassportSignInOptions = Partial<PassportSignInConfig>;

/**
 * The identity of the call's federated sign-in, written by `passportSignIn.authenticate`: what the
 * application turns into its own session or token. Sign-in pages are not Leyyo's business.
 */
export const FEDERATED_IDENTITY = token<FederatedIdentity>(FQN.of('FederatedIdentity'));

/**
 * Federated sign-in ("sign in with ...") with Passport strategies by name, on the HTTP requests of
 * a Leyyo server: a route of the start and one of the callback each call `authenticate`.
 */
export interface PassportSignIn {
  /**
   * Uses a strategy under a name, once; set it up at start, before the routes serve.
   * @throws {DeveloperError} `leyyo.security.passport.strategy-set` for a name used already,
   * `leyyo.security.passport.no-strategy` for an object without `authenticate`,
   * `leyyo.security.passport.invalid-name` for a name that is not kebab-case.
   */
  use(name: string, strategy: PassportStrategy): void;
  /** The names of the strategies in use. */
  readonly names: readonly string[];
  /** The settings in code, over `SECURITY_PASSPORT_*`; replaces those given before. */
  configure(options: PassportSignInOptions): void;
  /** The settings in effect. */
  readonly settings: Readonly<PassportSignInConfig>;
  /**
   * Runs a step of the strategy on the call's HTTP request: at the start it answers the redirect
   * to the identity provider (status and `Location` set on the answer), at the callback the
   * identity, also written to `FEDERATED_IDENTITY`. The state the strategy keeps between the two
   * (`state`, the PKCE verifier) travels in the encrypted state cookie. `options` go to the
   * strategy as they are (`{ scope: ['openid', 'email'] }`).
   * @throws {SignInFailedError} when the strategy refuses the sign-in.
   * @throws {SignInUnavailableError} when the identity provider cannot be asked, or a step takes
   * longer than `timeoutMs`.
   * @throws {DeveloperError} `leyyo.security.passport.unknown-strategy`,
   * `leyyo.security.passport.no-http-request` outside an HTTP call.
   * @throws {ConfigValueError} when the strategy keeps a state and `SECURITY_PASSPORT_SECRET` is
   * shorter than 32 bytes.
   */
  authenticate(name: string, ctx: HandlerContext, options?: object): Promise<SignInResult>;
  /** Drops the strategies and the settings in code. Only for tests. */
  $testReset(): void;
}

/** What the actions of a strategy settle to. */
type Settled =
  | { readonly kind: 'success'; readonly user: unknown; readonly info: unknown }
  | { readonly kind: 'fail'; readonly status: number | undefined }
  | { readonly kind: 'redirect'; readonly url: string; readonly status: number }
  | { readonly kind: 'pass' }
  | { readonly kind: 'error'; readonly error: unknown };

/** The errors of `passport-oauth2` that are the identity provider's refusal, not its failure. */
const REFUSALS: readonly string[] = ['AuthorizationError', 'TokenError'];

class PassportSignInImpl implements PassportSignIn {
  private readonly _strategies = new Map<string, PassportStrategy>();
  private _options: PassportSignInOptions = {};

  get names(): readonly string[] {
    return [...this._strategies.keys()];
  }

  get settings(): Readonly<PassportSignInConfig> {
    const base = config.isLoaded ? config.get(PassportSignInConfig) : new PassportSignInConfig();
    const o = this._options;
    return Object.freeze({
      secret: o.secret ?? base.secret,
      cookieName: o.cookieName ?? base.cookieName,
      cookiePath: o.cookiePath ?? base.cookiePath,
      cookieSameSite: o.cookieSameSite ?? base.cookieSameSite,
      stateMaxAgeSeconds: o.stateMaxAgeSeconds ?? base.stateMaxAgeSeconds,
      timeoutMs: o.timeoutMs ?? base.timeoutMs,
    });
  }

  use(name: string, strategy: PassportStrategy): void {
    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(name)) {
      throw new DeveloperError(
        'leyyo.security.passport.invalid-name',
        `The strategy name ${name} is not kebab-case`,
        {
          strategy: name,
          hint: 'A strategy is named in routes and logs; names are lowercase kebab-case.',
          fix: `Use a name such as ${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.`,
        },
      );
    }
    if (typeof (strategy as Partial<PassportStrategy> | undefined)?.authenticate !== 'function') {
      throw new DeveloperError(
        'leyyo.security.passport.no-strategy',
        `The strategy ${name} has no authenticate method`,
        {
          strategy: name,
          hint: 'A Passport strategy is an instance of its class: new OAuth2Strategy(options, verify).',
          fix: `Pass the strategy instance: passportSignIn.use('${name}', new Strategy(...)).`,
        },
      );
    }
    if (this._strategies.has(name)) {
      throw new DeveloperError(
        'leyyo.security.passport.strategy-set',
        `The strategy ${name} is used already`,
        {
          strategy: name,
          hint: 'One name stands for one identity provider; a second one would silently replace the first.',
          fix: `Use the second strategy under another name: passportSignIn.use('${name}-2', ...).`,
        },
      );
    }
    this._strategies.set(name, strategy);
  }

  configure(options: PassportSignInOptions): void {
    this._options = { ...options };
  }

  async authenticate(name: string, ctx: HandlerContext, options?: object): Promise<SignInResult> {
    const strategy = this._strategies.get(name);
    if (strategy === undefined) {
      throw new DeveloperError(
        'leyyo.security.passport.unknown-strategy',
        `No strategy is named ${name}`,
        {
          strategy: name,
          known: this.names,
          hint: 'A strategy is used under a name at start, before the routes of the sign-in serve.',
          fix: `passportSignIn.use('${name}', new Strategy(...)) at start, or correct the name.`,
        },
      );
    }
    const request = ctx.find(HTTP_REQUEST);
    if (request === undefined) {
      throw new DeveloperError(
        'leyyo.security.passport.no-http-request',
        `The sign-in with ${name} runs outside an HTTP call`,
        {
          strategy: name,
          where: `${ctx.host.name}.${ctx.member}`,
          hint: 'A federated sign-in is a browser going to the identity provider and back: it needs the HTTP request and its answer.',
          fix: 'Call passportSignIn.authenticate from the handler of an HTTP route (@leyyo/server).',
        },
      );
    }
    const settings = this.settings;
    const cookie = this._cookieOf(request, settings.cookieName);
    const session = await signInState.read(cookie, settings.secret);
    const before = JSON.stringify(session);
    const settled = await this._run(
      name,
      strategy,
      this._requestOf(ctx, request, session),
      options,
    );
    await this._keepState(ctx, session, before, cookie !== undefined, settings);
    try {
      return this._answer(name, ctx, settled);
    } catch (e) {
      // A success is told by who makes the session: until then nobody is signed in.
      auditSignal.report({
        action: 'user.sign-in',
        kind: 'sign-in',
        target: `passport.${name}`,
        error: e,
      });
      throw e;
    }
  }

  $testReset(): void {
    this._strategies.clear();
    this._options = {};
  }

  /** Runs the strategy on a copy of it with Passport's actions, until one of them is called. */
  private _run(
    name: string,
    strategy: PassportStrategy,
    req: PassportRequest,
    options: object | undefined,
  ): Promise<Settled> {
    const { timeoutMs } = this.settings;
    return new Promise<Settled>((resolve) => {
      let isSettled = false;
      const settle = (value: Settled): void => {
        if (!isSettled) {
          isSettled = true;
          clearTimeout(timer);
          resolve(value);
        }
      };
      const timer = setTimeout(() => {
        settle({
          kind: 'error',
          error: new SignInUnavailableError({ strategy: name, reason: 'timeout' }),
        });
      }, timeoutMs);
      // Passport's own way: the actions are set on an object made from the strategy.
      const actions = Object.assign(Object.create(strategy) as PassportStrategy, {
        success: (user: unknown, info?: unknown) => {
          settle({ kind: 'success', user, info });
        },
        fail: (challenge?: unknown, status?: unknown) => {
          settle({
            kind: 'fail',
            status:
              typeof challenge === 'number'
                ? challenge
                : typeof status === 'number'
                  ? status
                  : undefined,
          });
        },
        redirect: (url: string, status?: number) => {
          settle({ kind: 'redirect', url, status: status ?? 302 });
        },
        pass: () => {
          settle({ kind: 'pass' });
        },
        error: (error: unknown) => {
          settle({ kind: 'error', error });
        },
      });
      try {
        const answer: unknown = actions.authenticate(req, options);
        if (typeof (answer as { then?: unknown } | null)?.then === 'function') {
          (answer as Promise<unknown>).then(undefined, (e: unknown) => {
            settle({ kind: 'error', error: e });
          });
        }
      } catch (e) {
        settle({ kind: 'error', error: e });
      }
    });
  }

  private _answer(name: string, ctx: HandlerContext, settled: Settled): SignInResult {
    const response = ctx.find(HTTP_RESPONSE);
    switch (settled.kind) {
      case 'success': {
        const identity: FederatedIdentity = {
          strategy: name,
          user: settled.user,
          info: settled.info,
        };
        ctx.set(FEDERATED_IDENTITY, identity);
        return { outcome: 'success', ...identity };
      }
      case 'redirect':
        response?.setStatus(settled.status);
        response?.setHeader('Location', settled.url);
        // The address carries a one-time state; no cache keeps it.
        response?.setHeader('Cache-Control', 'no-store');
        return { outcome: 'redirect', url: settled.url, status: settled.status };
      case 'pass':
        return { outcome: 'pass' };
      case 'fail':
        throw new SignInFailedError({ strategy: name });
      case 'error': {
        const { error } = settled;
        if (error instanceof SignInUnavailableError) {
          throw error;
        }
        const errorName = error instanceof Error ? error.name : undefined;
        if (errorName !== undefined && REFUSALS.includes(errorName)) {
          throw SignInFailedError.from(error, { strategy: name });
        }
        throw SignInUnavailableError.from(error, { strategy: name, reason: 'error' });
      }
    }
  }

  /** Writes the state cookie when the strategy changed its session; deletes an emptied one. */
  private async _keepState(
    ctx: HandlerContext,
    session: SignInSession,
    before: string,
    hadCookie: boolean,
    settings: Readonly<PassportSignInConfig>,
  ): Promise<void> {
    if (JSON.stringify(session) === before) {
      return;
    }
    const response = ctx.find(HTTP_RESPONSE);
    const isEmpty = Object.keys(session).length === 0;
    if (isEmpty && !hadCookie) {
      return;
    }
    const sameSite =
      settings.cookieSameSite === 'none'
        ? 'none'
        : settings.cookieSameSite === 'strict'
          ? 'strict'
          : 'lax';
    const isLocal = config.isLoaded && config.get(CommonConfig).isLocal;
    const options = {
      httpOnly: true,
      // Secure off only on a local run over plain HTTP; SameSite=None needs it always.
      secure: sameSite === 'none' || !isLocal,
      sameSite,
      path: settings.cookiePath,
    } as const;
    if (isEmpty) {
      response?.setCookie(settings.cookieName, '', { ...options, maxAge: 0 });
      return;
    }
    const value = await signInState.write(session, settings.secret, settings.stateMaxAgeSeconds);
    response?.setCookie(settings.cookieName, value, {
      ...options,
      maxAge: settings.stateMaxAgeSeconds,
    });
  }

  /** The value of a cookie of the request, or `undefined`. */
  private _cookieOf(request: HttpRequest, name: string): string | undefined {
    for (const part of (request.headers['cookie'] ?? '').split(';')) {
      const index = part.indexOf('=');
      if (index > 0 && part.slice(0, index).trim() === name) {
        try {
          return decodeURIComponent(part.slice(index + 1).trim());
        } catch {
          // `%zz`: not a value this library wrote; as if it were not there.
          return undefined;
        }
      }
    }
    return undefined;
  }

  /** The Express-like request of a strategy. */
  private _requestOf(
    ctx: HandlerContext,
    request: HttpRequest,
    session: SignInSession,
  ): PassportRequest {
    const search = new URLSearchParams();
    for (const [key, value] of Object.entries(request.query)) {
      for (const one of typeof value === 'string' ? [value] : value) {
        search.append(key, one);
      }
    }
    const query = search.size === 0 ? '' : `?${search.toString()}`;
    const url = `${request.path}${query}`;
    // The scheme a trusted proxy states, else the transport's own (`requestTls` of the core).
    const callRequest = ctx.find(CALL_REQUEST);
    const isTls = callRequest !== undefined && requestTls.of(callRequest) === true;
    const socket = { encrypted: isTls, remoteAddress: request.peer };
    const header = (name: string): string | undefined => request.headers[name.toLowerCase()];
    return {
      method: request.method,
      url,
      originalUrl: url,
      path: request.path,
      query: request.query,
      params: request.params,
      headers: request.headers,
      body: request.body,
      protocol: isTls ? 'https' : 'http',
      secure: isTls,
      ip: request.ip,
      connection: socket,
      socket,
      app: { get: () => undefined },
      session,
      get: header,
      header,
    };
  }
}

/**
 * Federated sign-in with Passport strategies by name:
 * `passportSignIn.use('google', new GoogleStrategy({ ... }, verify))` at start, then
 * `await passportSignIn.authenticate('google', ctx)` in the start and callback routes.
 */
export const passportSignIn: PassportSignIn = new PassportSignInImpl();
