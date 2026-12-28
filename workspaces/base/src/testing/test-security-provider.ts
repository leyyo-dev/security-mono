import {
  AUTH_CLAIMS,
  CALL_REQUEST,
  CommonConfig,
  config,
  deployment,
  DeveloperError,
  token,
  type HandlerContext,
  type ProviderFactory,
} from '@leyyo/core';
import { CredentialsInvalidError } from '../errors/credentials-invalid.error.ts';
import type { AuthScheme } from '../auth-schemes.ts';
import type { PolicySubject } from '../policy.ts';
import {
  SecurityProvider,
  SecuritySetup,
  type CallerGrants,
  type SecurityOptions,
  type SecuritySetupOptions,
} from '../security-provider.ts';
import { FQN } from '../leyyo/namespace.ts';

/** Who a test call is: its user, claims, grants and policy subject. */
export interface TestIdentity {
  /** The subject, written to `sub` of `AUTH_CLAIMS`. */
  readonly sub?: string;
  /** Written to `AUTH_CLAIMS`, with `sub` on top when it is given. */
  readonly claims?: Readonly<Record<string, unknown>>;
  /** Answered by `@LoadPermissions`; a list left out is written empty. */
  readonly permissions?: readonly string[];
  readonly roles?: readonly string[];
  readonly groups?: readonly string[];
  /** Answered by `@LoadSubject`; `@LoadSubject` answers 403 without it. */
  readonly subject?: PolicySubject;
}

/** The options of `.test(...)`. */
export interface TestSecurityOptions {
  /** The identity of a call that carries no `Test` credential; such a call gets 401 without it. */
  readonly identity?: TestIdentity;
  /**
   * Stands in for the application's own security provider, as `overrideGuard` of NestJS does
   * (nvl-1036): attached in the `setup` of a test application, before the start, it makes the
   * application's later `.attach()` of its provider (a JWT one, at `@OnBootstrap`) attach nothing,
   * so the routes are called with a role and no token. Off by default: the second provider fails
   * the start, as in production.
   */
  readonly isStandIn?: boolean;
}

/** The options a test security setup collects. */
export interface TestSecuritySetupOptions extends SecuritySetupOptions {
  readonly test?: TestSecurityOptions;
}

/** The identity of the call, as the `test` scheme read it. */
const IDENTITY = token<TestIdentity>(FQN.of('TestIdentity'));

/** The scheme word of the header: `Authorization: Test <base64url of the identity's JSON>`. */
const SCHEME = 'test';

/** A credential that stands for the default identity of the setup. */
const DEFAULT_CREDENTIAL = '';

/** The setup of the test security provider: `.test(...)`, `.security(...)`, `.attach()`. */
export class TestSecuritySetup extends SecuritySetup<
  TestSecurityProvider,
  TestSecuritySetupOptions
> {
  /** The identity of calls without a `Test` credential. */
  test(options: TestSecurityOptions): this {
    return this.set('test', options);
  }
}

/**
 * A security provider for tests (`@leyyo/security/testing`): its `test` scheme takes the identity
 * of a call from `Authorization: Test <credential>` (`TestSecurityProvider.header(identity)`), or
 * the identity of `.test({ identity })` when the call carries none, and answers `@LoadPermissions`
 * and `@LoadSubject` from it, so secured routes are tested without a JWT:
 * `TestSecurityProvider.create().test({ identity: { sub: 'u1', permissions: ['orders:read'] } }).attach()`.
 * It refuses to attach in `production` and `staging`, and where no environment is stated.
 */
export class TestSecurityProvider extends SecurityProvider<undefined> {
  readonly native = undefined;
  private readonly _identity: TestIdentity | undefined;
  private readonly _isStandIn: boolean;

  /** The setup of the test security provider. */
  static create(name?: string): TestSecuritySetup {
    const factory: ProviderFactory<TestSecurityProvider, TestSecuritySetupOptions> = (o, n) =>
      new TestSecurityProvider(n, o.security, o.test);
    return new TestSecuritySetup(name, factory);
  }

  /**
   * The headers of a call made as `identity`: `{ authorization: 'Test <credential>' }`, the
   * credential the base64url of its JSON.
   */
  static header(identity: TestIdentity): Readonly<Record<string, string>> {
    const credential = Buffer.from(JSON.stringify(identity)).toString('base64url');
    return { authorization: `Test ${credential}` };
  }

  /**
   * @throws {DeveloperError} `leyyo.security.test-provider-outside-tests` outside `test` and
   * `development` (and a developer machine, `IS_LOCAL`).
   */
  protected constructor(
    name: string | undefined,
    options: SecurityOptions | undefined,
    test: TestSecurityOptions | undefined,
  ) {
    super('test', name, { defaultSchemes: [SCHEME], ...options });
    const environment = deployment.environment;
    const isLocal = config.isLoaded && config.get(CommonConfig).isLocal;
    if (environment !== 'test' && environment !== 'development' && !isLocal) {
      throw new DeveloperError(
        'leyyo.security.test-provider-outside-tests',
        `The test security provider takes any identity a call names, so it does not attach in ${environment}`,
        {
          environment,
          hint: 'TestSecurityProvider accepts the identity a call writes in its header; outside tests it would let anyone in. An unstated environment is production.',
          fix: 'Attach it only in tests (NODE_ENV=test, which Vitest sets) or in development (DEPLOY_ENV=development); attach the provider of your identity provider elsewhere.',
        },
      );
    }
    this._identity = test?.identity;
    this._isStandIn = test?.isStandIn === true;
  }

  /**
   *
   */
  override isStandIn(): boolean {
    return this._isStandIn;
  }

  /** The `test` scheme. */
  override schemes(): Readonly<Record<string, AuthScheme>> {
    return {
      [SCHEME]: {
        extract: (ctx) => this._extract(ctx),
        verify: (credential, ctx) => {
          this._verify(credential, ctx);
        },
      },
    };
  }

  /** The grants of the call's identity. */
  override loadPermissions(ctx: HandlerContext): CallerGrants {
    const { permissions, roles, groups } = ctx.find(IDENTITY) ?? {};
    return {
      ...(permissions === undefined ? {} : { permissions }),
      ...(roles === undefined ? {} : { roles }),
      ...(groups === undefined ? {} : { groups }),
    };
  }

  /** The policy subject of the call's identity; `false` (403) without one. */
  override loadSubject(ctx: HandlerContext): PolicySubject | false {
    return ctx.find(IDENTITY)?.subject ?? false;
  }

  private _extract(ctx: HandlerContext): string | undefined {
    const header = ctx.find(CALL_REQUEST)?.headers['authorization'];
    const [scheme, value, ...rest] = (header ?? '').trim().split(/\s+/);
    if (scheme?.toLowerCase() === SCHEME && value !== undefined && rest.length === 0) {
      return value;
    }
    return this._identity === undefined ? undefined : DEFAULT_CREDENTIAL;
  }

  /** @throws {CredentialsInvalidError} a credential that is not the JSON of an identity. */
  private _verify(credential: string, ctx: HandlerContext): void {
    const identity = credential === DEFAULT_CREDENTIAL ? this._identity : this._parse(credential);
    if (identity === undefined) {
      throw new CredentialsInvalidError();
    }
    ctx.set(IDENTITY, identity);
    ctx.set(AUTH_CLAIMS, {
      ...identity.claims,
      ...(identity.sub === undefined ? {} : { sub: identity.sub }),
    });
  }

  private _parse(credential: string): TestIdentity | undefined {
    try {
      const parsed: unknown = JSON.parse(Buffer.from(credential, 'base64url').toString('utf8'));
      return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
        ? parsed
        : undefined;
    } catch {
      return undefined;
    }
  }
}
