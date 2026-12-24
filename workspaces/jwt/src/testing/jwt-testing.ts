import { CommonConfig, config, deployment, DeveloperError, provider } from '@leyyo/core';
import { SecurityProvider } from '@leyyo/security';
import { SignJWT } from 'jose';
import { JwtSecurityProvider } from '../jwt-security-provider.ts';

/** How `jwtTesting.token` signs, over the settings of the attached provider. */
export interface JwtTestTokenOptions {
  /** The lifetime (`5m`, `1h`, a jose time span); `5m` by default. */
  readonly expiresIn?: string;
  /** The `iss` claim; the first of `SECURITY_JWT_ISSUERS` by default. */
  readonly issuer?: string;
  /** The `aud` claim; the first of `SECURITY_JWT_AUDIENCES` by default. */
  readonly audience?: string;
}

/** Tokens for the tests of an application secured by `@leyyo/security-jwt`. */
export interface JwtTesting {
  /**
   * A token the attached JWT provider accepts, with these claims (`{ roles: ['manager'] }`):
   * signed with `SECURITY_JWT_SECRET`, the first of its issuers and audiences, the first accepted
   * `typ` (`at+jwt`), `sub` `test-user` unless the claims name one, valid for five minutes.
   * @throws {DeveloperError} `leyyo.security-jwt.testing.outside-tests` outside `test` and
   * `development`, `leyyo.security-jwt.testing.no-provider` without an attached JWT provider,
   * `leyyo.security-jwt.testing.no-secret` for a provider that verifies with a key set.
   */
  token(claims?: Readonly<Record<string, unknown>>, options?: JwtTestTokenOptions): Promise<string>;
}

class JwtTestingImpl implements JwtTesting {
  async token(
    claims: Readonly<Record<string, unknown>> = {},
    options: JwtTestTokenOptions = {},
  ): Promise<string> {
    this._checkEnvironment();
    const settings = this._provider().settings.current;
    if (settings === undefined || settings.secret === '') {
      throw new DeveloperError(
        'leyyo.security-jwt.testing.no-secret',
        'jwtTesting.token signs with SECURITY_JWT_SECRET, which the JWT provider does not have',
        {
          hint: 'A provider that verifies with the key set of an identity provider (SECURITY_JWT_JWKS_URL) takes only tokens signed by that identity provider; a test cannot sign them.',
          fix: "Give the test application a secret (testKit.app({ config: { SECURITY_JWT_SECRET: randomBytes(32).toString('hex') } })), or test the roles without a token with TestSecurityProvider of @leyyo/security/testing.",
        },
      );
    }
    const algorithm = settings.algorithms.find((a) => a.startsWith('HS')) ?? 'HS256';
    const type = settings.types[0];
    const jwt = new SignJWT({ ...claims })
      .setProtectedHeader(type === undefined ? { alg: algorithm } : { alg: algorithm, typ: type })
      .setIssuedAt()
      .setExpirationTime(options.expiresIn ?? '5m');
    if (typeof claims['sub'] !== 'string') {
      jwt.setSubject('test-user');
    }
    const issuer = options.issuer ?? settings.issuers[0];
    if (issuer !== undefined) {
      jwt.setIssuer(issuer);
    }
    const audience = options.audience ?? settings.audiences[0];
    if (audience !== undefined) {
      jwt.setAudience(audience);
    }
    return jwt.sign(new TextEncoder().encode(settings.secret));
  }

  private _provider(): JwtSecurityProvider {
    const attached = provider.find(SecurityProvider);
    if (!(attached instanceof JwtSecurityProvider)) {
      throw new DeveloperError(
        'leyyo.security-jwt.testing.no-provider',
        'jwtTesting.token needs an attached JWT security provider',
        {
          provider: attached?.label,
          hint: 'The token takes its secret, issuer, audience and type from the provider that checks it, so it is made after the application started.',
          fix: 'Call it inside a test of a started application (vitestKit.useTestApp(...)), whose setup attaches JwtSecurityProvider or a provider built on it.',
        },
      );
    }
    return attached;
  }

  private _checkEnvironment(): void {
    const environment = deployment.environment;
    const isLocal = config.isLoaded && config.get(CommonConfig).isLocal;
    if (environment !== 'test' && environment !== 'development' && !isLocal) {
      throw new DeveloperError(
        'leyyo.security-jwt.testing.outside-tests',
        `jwtTesting.token signs tokens with the application's secret, so it does not run in ${environment}`,
        {
          environment,
          hint: 'A token signed with the secret is accepted as any caller; outside tests it would let anyone in.',
          fix: 'Use it only in tests (NODE_ENV=test, which Vitest sets) or in development.',
        },
      );
    }
  }
}

/** Tokens for tests (`@leyyo/security-jwt/testing`). */
export const jwtTesting: JwtTesting = new JwtTestingImpl();
