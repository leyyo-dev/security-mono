import {
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  PipelineSettings,
  provider,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import {
  SecurityProvider,
  SecuritySetup,
  type AuthScheme,
  type SecurityOptions,
  type SecuritySetupOptions,
} from '@leyyo/security';

/** Options of a route, stored as the routes of `@leyyo/common-http` store them. */
interface RouteOptions {
  readonly method: 'GET' | 'POST';
  readonly path: string;
}

/**
 * Defines the HTTP host and endpoint decorators of a test file under its own FQNs:
 * `const { Api, Get, Post } = httpFixture('claims-test')`, then `@Api()` and `@Get('/path')`.
 */
export function httpFixture(prefix: string) {
  const hostDef = defineHost({ fqn: `${prefix}.Api`, context: 'http' });
  const routeDef = defineEndpoint<RouteOptions>({ fqn: `${prefix}.Route`, context: 'http' });
  return {
    Api: hostDef.factory(() => hostDef.decorate()),
    Get: routeDef.factory((path: string) => routeDef.decorate({ method: 'GET', path })),
    Post: routeDef.factory((path: string) => routeDef.decorate({ method: 'POST', path })),
  };
}

/** Compiles the handler of a method with its own container and runs it with the raw input. */
export function invokeHandler(
  cls: AnyClass,
  member: string,
  raw: unknown,
  pipeline = new PipelineSettings(),
): ReturnType<ReturnType<typeof compileHandler>['invoke']> {
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline,
  }).invoke(raw);
}

/** The methods of `SecurityProvider` a test may answer; the others keep their defaults. */
export type SecurityAnswers = Partial<
  Pick<
    SecurityProvider,
    | 'loadPermissions'
    | 'loadSubject'
    | 'hasPermission'
    | 'denyPermission'
    | 'hasRole'
    | 'denyRole'
    | 'hasGroup'
    | 'denyGroup'
    | 'facet'
    | 'recordSubject'
    | 'gates'
    | 'isMachine'
    | 'verifyBinding'
    | 'groupsFromToken'
  >
> & {
  /**
   * The `test` scheme, made the default: the call is authenticated when it answers `true` (and
   * writes what it proves); `false` is a call without credentials (401).
   */
  readonly authenticate?: (ctx: HandlerContext) => boolean;
};

/**
 * A scheme from a function: its credential is there when the function answers `true`, so a call
 * it refuses is a call without credentials (401).
 */
export function testScheme(authenticate: (ctx: HandlerContext) => boolean): AuthScheme {
  return {
    extract: (ctx) => (authenticate(ctx) ? 'test' : undefined),
    verify: () => undefined,
  };
}

/**
 * Attaches a security provider of the test, in place of one attached before: only the methods it
 * is given are overridden, so a method without a default stays unanswered.
 */
export function attachSecurity(
  answers: SecurityAnswers = {},
  options: SecurityOptions = {},
): SecurityProvider {
  provider.$testClear('security');
  class TestSecurityProvider extends SecurityProvider<undefined> {
    readonly native = undefined;
    static create(): SecuritySetup<TestSecurityProvider> {
      return new SecuritySetup(
        undefined,
        (o: Readonly<SecuritySetupOptions>) => new TestSecurityProvider(o.security),
      );
    }
    protected constructor(security: SecurityOptions | undefined) {
      super('test', undefined, security);
    }
  }
  const { authenticate, ...methods } = answers;
  Object.assign(TestSecurityProvider.prototype, methods);
  const schemes = authenticate === undefined ? {} : { test: testScheme(authenticate) };
  return TestSecurityProvider.create()
    .security({
      ...(authenticate === undefined ? {} : { defaultSchemes: ['test'] }),
      ...options,
      schemes: { ...schemes, ...options.schemes },
    })
    .attach();
}
