import { afterAll, afterEach, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch, testTool } from '@leyyo/core/testing';
import {
  Container,
  DeveloperError,
  defineUnit,
  Fqn,
  Injectable,
  Lifecycle,
  lazyHost,
  logger,
  Output,
  pipeline,
  registry,
  Registry,
  type AnyClass,
} from '@leyyo/core';
import {
  Authenticate,
  Authorize,
  AuthorizeQuery,
  Gate,
  GateHandler,
  gates,
  type GateQuestion,
  HasPermission,
  LoadPermissions,
  LoadSubject,
  RequireAcr,
} from '@leyyo/security';
import { attachSecurity } from './support.ts';
import { Api, Get, Post } from './fixtures/late-http.ts';

const authenticate = (): boolean => true;

// One application for the file: the classes of these tests are defined after its start, so a
// second start would find them in the registry and refuse to start.
const container = new Container({ classes: (cls: AnyClass) => cls.name.startsWith('Late') });
const lifecycle = new Lifecycle({ container, registry: new Registry() });
const options = { container, lifecycle };

beforeAll(async () => {
  attachSecurity({ authenticate, loadPermissions: () => ({}) });
  await lifecycle.start();
});
afterAll(async () => {
  await lifecycle.stop();
});
afterEach(() => {
  attachSecurity({ authenticate, loadPermissions: () => ({}) });
});

/**
 * A unit whose entry is the class `define` makes, defined while the unit loads (as the import of
 * a lazy file defines it), once.
 */
function lateUnit(fqn: string, define: (fqn: string) => AnyClass) {
  let defined: AnyClass | undefined;
  return defineUnit(`${fqn}.unit`, {
    entries: {
      [fqn]: () => {
        defined ??= define(fqn);
        return Promise.resolve();
      },
    },
  });
}

describe('checks of the classes loaded after the start', () => {
  test('[security-t214] a lazy class whose deny rule meets no @LoadPermissions fails its load with the key, unlogged for its caller to log, and never serves', async () => {
    const unit = defineUnit('late-test.Grants', {
      entries: { 'late-test.LateGrantsApi': () => import('./fixtures/late-grants.ts') },
    });
    const lines = logger.$testCapture();
    try {
      const error = await testTool.rejectionOf(unit.load(options));
      assert.ok(error instanceof DeveloperError);
      testMatch.like(error, {
        code: 'leyyo.security.auth.no-grants',
        params: { where: 'LateGrantsApi.list', rule: 'leyyo.security.DenyPermission' },
      });
      assert.equal(unit.state, 'failed');
      const { LateGrantsApi } = await import('./fixtures/late-grants.ts');
      assert.equal(container.isResolved(LateGrantsApi), false);
      // The caller of the load logs it once (core 2.0.240, common-1525), not the check.
      const logged = lines.filter((l) => l.error?.code === 'leyyo.security.auth.no-grants');
      assert.equal(logged.length, 0);
    } finally {
      logger.$testReset();
    }

    // A retry finds the file loaded and checks the class again.
    const again = await testTool.rejectionOf(unit.load(options));
    assert.equal((again as DeveloperError).code, 'leyyo.security.auth.no-grants');

    // Loaded for the app, the grants are in the chain: the next load passes.
    pipeline.use(registry.get(LoadPermissions));
    try {
      await unit.load(options);
      assert.equal(unit.state, 'ready');
    } finally {
      pipeline.$testReset();
    }
  });

  test('[security-t215] every start check runs on a late class: the caller, ACR levels, schemes, provider hooks, gates, record reads, @Authorize', async () => {
    const refusal = async (key: string, define: (fqn: string) => AnyClass): Promise<void> => {
      const unit = lateUnit(`late-test.${key.split('.').pop() ?? key}`, define);
      const error = await testTool.rejectionOf(unit.load(options));
      assert.equal((error as DeveloperError).code, key);
      assert.equal(unit.state, 'failed');
    };

    await refusal('leyyo.security.auth.no-authentication', (fqn) => {
      @Fqn(fqn)
      @Api()
      class LateAnonApi {
        @Get('/anon')
        @HasPermission('anon:read')
        @Output('string')
        read(): string {
          return 'anon';
        }
      }
      return LateAnonApi;
    });
    await refusal('leyyo.security.token.unknown-acr', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate()
      class LateAcrApi {
        @Get('/acr')
        @RequireAcr('platinum')
        @Output('string')
        read(): string {
          return 'acr';
        }
      }
      return LateAcrApi;
    });
    await refusal('leyyo.security.auth.unknown-scheme', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate('nowhere')
      class LateSchemeApi {
        @Get('/scheme')
        @Output('string')
        read(): string {
          return 'scheme';
        }
      }
      return LateSchemeApi;
    });
    await refusal('leyyo.security.provider.missing-hook', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate()
      @LoadSubject()
      class LateSubjectApi {
        @Get('/subject')
        @Output('string')
        read(): string {
          return 'subject';
        }
      }
      return LateSubjectApi;
    });
    await refusal('leyyo.security.gate.unknown', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate()
      class LateGateApi {
        @Get('/gate')
        @Gate('nowhere')
        @Output('string')
        read(): string {
          return 'gate';
        }
      }
      return LateGateApi;
    });
    attachSecurity({ authenticate, loadPermissions: () => ({}), recordSubject: () => ({}) });
    await refusal('leyyo.security.record.no-applier', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate()
      @AuthorizeQuery('read')
      class LateQueryApi {
        @Get('/query')
        @Output('string')
        read(): string {
          return 'query';
        }
      }
      return LateQueryApi;
    });
    attachSecurity({ authenticate, loadPermissions: () => ({}), loadSubject: () => false });
    await refusal('leyyo.security.policy.authorize-write', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate()
      @LoadSubject()
      class LateWriteApi {
        @Post('/write')
        @Authorize('update')
        @Output('string')
        write(): string {
          return 'write';
        }
      }
      return LateWriteApi;
    });
  });

  test('[security-t245] a @GateHandler of a unit loaded after the start becomes a gate its @Gate names (security-217)', async () => {
    let asked = 0;
    const unit = lateUnit('late-test.LateGatedApi', (fqn) => {
      @Injectable()
      class LateGates {
        @GateHandler('late-hours')
        lateHours(q: GateQuestion): boolean {
          asked += 1;
          return q.gate === 'late-hours';
        }
      }
      @Fqn(fqn)
      @Api()
      @Authenticate()
      class LateGatedApi {
        @Get('/gated')
        @Gate('late-hours')
        @Output('string')
        read(): string {
          return LateGates.name;
        }
      }
      return LateGatedApi;
    });
    await unit.load(options);
    assert.equal(unit.state, 'ready');
    assert.equal(gates.has('late-hours'), true);
    assert.equal(gates.passes(['late-hours'], { find: () => undefined }), true);
    assert.equal(asked, 1);
  });

  test('[security-t216] through a lazy host the area fails the load with the error of the check; a class that passes loads', async () => {
    const errors = {
      invalid: (fqn: string) => new DeveloperError('late-test.invalid', fqn),
      unlisted: (fqn: string) => new DeveloperError('late-test.unlisted', fqn),
      loadFailed: (e: unknown, fqn: string) =>
        DeveloperError.from(e, `${fqn} could not be loaded`, { $code: 'late-test.load-failed' }),
    };
    const prepared: string[] = [];
    const host = (fqn: string) =>
      lazyHost<string>(fqn, {
        errors,
        prepare: (target) => {
          prepared.push((target as AnyClass).name);
          return fqn;
        },
      });

    lateUnit('late-test.LateHostDenied', (fqn) => {
      @Fqn(fqn)
      @Api()
      class LateHostDeniedApi {
        @Get('/denied')
        @HasPermission('denied:read')
        @Output('string')
        read(): string {
          return 'denied';
        }
      }
      return LateHostDeniedApi;
    });
    const denied = host('late-test.LateHostDenied');
    denied.check();
    // `DeveloperError.from` of the area keeps a developer error as it is: the area fails (and
    // logs) the load with the key of the check.
    const error = await testTool.rejectionOf(denied.load(options));
    testMatch.like(error, {
      code: 'leyyo.security.auth.no-authentication',
      params: { where: 'LateHostDeniedApi.read' },
    });
    assert.equal(denied.isLoaded, false);
    testMatch.same(prepared, []);

    lateUnit('late-test.LateHostAllowed', (fqn) => {
      @Fqn(fqn)
      @Api()
      @Authenticate()
      class LateHostAllowedApi {
        @Get('/allowed')
        @HasPermission('allowed:read')
        @Output('string')
        read(): string {
          return 'allowed';
        }
      }
      return LateHostAllowedApi;
    });
    pipeline.use(registry.get(LoadPermissions));
    try {
      const allowed = host('late-test.LateHostAllowed');
      assert.equal(await allowed.load(options), 'late-test.LateHostAllowed');
      testMatch.same(prepared, ['LateHostAllowedApi']);
    } finally {
      pipeline.$testReset();
    }
  });
});
