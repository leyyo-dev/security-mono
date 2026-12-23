import { afterAll, afterEach, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  Container,
  defineCheck,
  defineInterceptor,
  defineUnit,
  Fqn,
  Lifecycle,
  Output,
  pipeline,
  PipelineSettings,
  registry,
  Registry,
  UnauthorizedError,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import { Authenticate, Public } from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('self-secured-test');

/** The raw input of the calls: the signature the sender would send. */
interface Raw {
  readonly signature?: string;
}

/** The calls the signature rule let through, in order. */
const verified: string[] = [];

// As `@VerifyWebhook` of `@leyyo/webhook-receiver`, `@PaymentWebhook` and `@SmsReports` are
// defined: the signature is the credential of the call, around the checks.
const signedDef = defineInterceptor({
  fqn: 'self-secured-test.VerifySignature',
  contexts: ['http'],
  tags: ['security', 'secures-itself', 'route-only'],
  wraps: 'call',
  callback: (ctx: HandlerContext, _options: undefined, call: () => Promise<unknown>) => {
    const signature = (ctx.raw as Raw | undefined)?.signature;
    if (signature !== 'good') {
      throw new UnauthorizedError({ middleware: 'self-secured-test.VerifySignature' });
    }
    verified.push(`${ctx.host.name}.${ctx.member}`);
    return call();
  },
});
const VerifySignature = signedDef.factory(() => signedDef.decorate());

// A rule of another package that is security for its route and does not say it secures itself.
const guardDef = defineCheck({
  fqn: 'self-secured-test.Guard',
  contexts: ['http'],
  tags: ['security'],
  failure: UnauthorizedError,
  callback: () => true,
});
const Guard = guardDef.factory(() => guardDef.decorate());

// Nobody is authenticated: a route that still asks for a user answers 401.
const authenticate = (): boolean => false;

// One application for the file: the classes of these tests are defined after its start, as in
// `late-classes.test.ts`, so every check runs on the load of their unit.
const container = new Container({ classes: (cls: AnyClass) => cls.name.startsWith('Signed') });
const lifecycle = new Lifecycle({ container, registry: new Registry() });
const options = { container, lifecycle };

beforeAll(async () => {
  attachSecurity({ authenticate });
  await lifecycle.start();
});
afterAll(async () => {
  await lifecycle.stop();
});
afterEach(() => {
  pipeline.$testReset();
  verified.length = 0;
});

/** A unit whose entry is the class `define` makes, defined while the unit loads, once. */
function lateUnit(fqn: string, define: (fqn: string) => AnyClass) {
  let defined: AnyClass | undefined;
  return {
    unit: defineUnit(`${fqn}.unit`, {
      entries: {
        [fqn]: () => {
          defined ??= define(fqn);
          return Promise.resolve();
        },
      },
    }),
    cls: (): AnyClass => {
      assert.ok(defined !== undefined, 'the unit is loaded');
      return defined;
    },
  };
}

describe('a rule that secures its route by itself (secures-itself)', () => {
  test('[security-t286] @Public() next to a self-securing rule starts on an application that authenticates every route, and the call is checked by the rule alone: no user is asked', async () => {
    pipeline.use(registry.get(Authenticate));
    const late = lateUnit('self-secured-test.SignedPublic', (fqn) => {
      @Fqn(fqn)
      @Api()
      class SignedPublicApi {
        @Get('/hooks/github')
        @Public()
        @VerifySignature()
        @Output('string')
        github(): string {
          return 'taken';
        }
      }
      return SignedPublicApi;
    });
    await late.unit.load(options);
    assert.equal(late.unit.state, 'ready');

    const settings = new PipelineSettings().use(registry.get(Authenticate));
    // The signature holds: the handler runs, though nobody is authenticated.
    testMatch.like(await invokeHandler(late.cls(), 'github', { signature: 'good' }, settings), {
      ok: true,
      body: 'taken',
    });
    testMatch.same(verified, ['SignedPublicApi.github']);
    // @Public dropped the app's @Authenticate, never the rule of the route: a forged call is refused.
    testMatch.like(await invokeHandler(late.cls(), 'github', { signature: 'forged' }, settings), {
      ok: false,
      status: 401,
    });
    testMatch.same(verified, ['SignedPublicApi.github']);
  });

  test('[security-t287] a self-securing rule without @Public() starts too, with and without @Authenticate for the app; with it the route asks for a user as well, so a sender that only signs gets 401', async () => {
    const alone = lateUnit('self-secured-test.SignedAlone', (fqn) => {
      @Fqn(fqn)
      @Api()
      class SignedAloneApi {
        @Get('/hooks/alone')
        @VerifySignature()
        @Output('string')
        take(): string {
          return 'taken';
        }
      }
      return SignedAloneApi;
    });
    // No @Authenticate anywhere: the rule is the security of the route.
    await alone.unit.load(options);
    assert.equal(alone.unit.state, 'ready');
    testMatch.like(await invokeHandler(alone.cls(), 'take', { signature: 'good' }), {
      ok: true,
      body: 'taken',
    });

    pipeline.use(registry.get(Authenticate));
    const both = lateUnit('self-secured-test.SignedBoth', (fqn) => {
      @Fqn(fqn)
      @Api()
      class SignedBothApi {
        @Get('/hooks/both')
        @VerifySignature()
        @Output('string')
        take(): string {
          return 'taken';
        }
      }
      return SignedBothApi;
    });
    await both.unit.load(options);
    assert.equal(both.unit.state, 'ready');
    // The app's @Authenticate stays on the route: the signature holds, and a user is still asked.
    const settings = new PipelineSettings().use(registry.get(Authenticate));
    testMatch.like(await invokeHandler(both.cls(), 'take', { signature: 'good' }, settings), {
      ok: false,
      status: 401,
    });
    testMatch.same(verified, ['SignedAloneApi.take', 'SignedBothApi.take']);
  });

  test('[security-t288] a security rule of another package that does not say it secures itself still needs @Authenticate, and the fix names the tag', async () => {
    const late = lateUnit('self-secured-test.SignedGuarded', (fqn) => {
      @Fqn(fqn)
      @Api()
      class SignedGuardedApi {
        @Get('/guarded')
        @Public()
        @Guard()
        @Output('string')
        read(): string {
          return 'guarded';
        }
      }
      return SignedGuardedApi;
    });
    const error = await testTool.rejectionOf(late.unit.load(options));
    testMatch.like(error, {
      code: 'leyyo.security.auth.no-authentication',
      params: { where: 'SignedGuardedApi.read', rule: 'self-secured-test.Guard' },
    });
    const fix = (error as { params: { fix: string } }).params.fix;
    assert.match(fix, /Put @Authenticate\(\) on SignedGuardedApi/);
    assert.match(fix, /tags: \['security', 'secures-itself'\]/);
    assert.equal(late.unit.state, 'failed');
  });

  test("[security-t289] a self-securing rule on the class stays under a method's @Public(): the start passes, the call is still checked by the rule, and no user is asked", async () => {
    pipeline.use(registry.get(Authenticate));
    const late = lateUnit('self-secured-test.SignedClass', (fqn) => {
      @Fqn(fqn)
      @Api()
      @VerifySignature()
      class SignedClassApi {
        @Get('/hooks/opened')
        @Public()
        @Output('string')
        opened(): string {
          return 'opened';
        }

        @Get('/hooks/closed')
        @Output('string')
        closed(): string {
          return 'closed';
        }
      }
      return SignedClassApi;
    });
    await late.unit.load(options);
    assert.equal(late.unit.state, 'ready');

    const settings = new PipelineSettings().use(registry.get(Authenticate));
    // @Public on the method drops the app's @Authenticate, never the rule of the class: a forged
    // call and one without a signature are refused, a signed one runs with nobody authenticated.
    for (const raw of [{ signature: 'forged' }, {}]) {
      testMatch.like(await invokeHandler(late.cls(), 'opened', raw, settings), {
        ok: false,
        status: 401,
      });
    }
    testMatch.same(verified, []);
    testMatch.like(await invokeHandler(late.cls(), 'opened', { signature: 'good' }, settings), {
      ok: true,
      body: 'opened',
    });
    testMatch.same(verified, ['SignedClassApi.opened']);
    // The control: without @Public() the route asks for the signature and a user.
    testMatch.like(await invokeHandler(late.cls(), 'closed', { signature: 'good' }, settings), {
      ok: false,
      status: 401,
    });
    testMatch.same(verified, ['SignedClassApi.opened', 'SignedClassApi.closed']);
  });
});
