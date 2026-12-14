import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  AUTH_CLAIMS,
  Container,
  Injectable,
  lifecycleExtensions,
  Output,
  PERMISSIONS,
  type AnyClass,
} from '@leyyo/core';
import {
  Authenticate,
  Gate,
  GateHandler,
  gates,
  LoadPermissions,
  type GateQuestion,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('gates-test');

type Raw = Record<string, unknown>;

attachSecurity({
  authenticate: (ctx) => {
    ctx.set(AUTH_CLAIMS, (ctx.raw as Raw | undefined) ?? {});
    return true;
  },
  loadPermissions: () => ({ permissions: ['report:export'] }),
});

const claim = (q: GateQuestion, name: string): unknown => q.scope.find(AUTH_CLAIMS)?.[name];

@Api()
@Authenticate()
@LoadPermissions()
class GateApi {
  @Get('/export')
  @Gate('work-hours', 'mfa-recent')
  @Output('string')
  export(): string {
    return 'export';
  }
}

function run(member: string, raw: Raw, cls: AnyClass = GateApi) {
  return invokeHandler(cls, member, raw);
}

afterEach(() => {
  gates.$testReset();
});

describe('gates', () => {
  test('[security-t53] every gate of an endpoint must pass; the first closed one is named', async () => {
    gates.register('work-hours', (q) => claim(q, 'hour') === 10);
    gates.register('mfa-recent', (q) => claim(q, 'mfa') === true);
    testMatch.like(await run('export', { hour: 10, mfa: true }), { ok: true });
    testMatch.like(await run('export', { hour: 22, mfa: true }), {
      status: 403,
      body: { name: 'leyyo.security.GateClosedError', params: { gate: 'work-hours' } },
    });
    testMatch.like(await run('export', { hour: 10 }), {
      body: { params: { gate: 'mfa-recent' } },
    });
  });

  test('[security-t54] a gate reads what IAM granted; an evaluator asks with the action and resource', () => {
    const asked: GateQuestion[] = [];
    gates.register('owner-only', (q) => {
      asked.push(q);
      return q.scope.find(PERMISSIONS)?.includes('report:export') === true;
    });
    const scope = { find: () => ['report:export'] as never };
    assert.equal(gates.passes(['owner-only'], scope, 'export', 'report'), true);
    assert.equal(gates.passes([], scope), true);
    testMatch.like(asked[0], { gate: 'owner-only', action: 'export', resource: 'report' });
  });

  test('[security-t55] an unknown gate fails at start and when asked; a name is registered once', () => {
    gates.register('work-hours', () => true);
    assert.throws(
      () => {
        gates.verify();
      },
      testMatch.error({ code: 'leyyo.security.gate.unknown' }),
    );
    assert.throws(
      () => gates.passes(['nope'], { find: () => undefined }),
      testMatch.error({ code: 'leyyo.security.gate.unknown' }),
    );
    assert.throws(
      () => {
        gates.register('work-hours', () => true);
      },
      testMatch.error({ code: 'leyyo.security.gate.gate-set' }),
    );
    assert.throws(() => Gate(), testMatch.error({ code: 'leyyo.security.gate.no-name' }));
  });

  test('[security-t240] a gate name is looked up among the gates only, never on Object.prototype', () => {
    for (const name of ['constructor', 'toString', 'hasOwnProperty']) {
      assert.throws(
        () => gates.passes([name], { find: () => undefined }),
        testMatch.error({ code: 'leyyo.security.gate.unknown' }),
        name,
      );
    }
  });

  test('[security-t56] @GateHandler methods become gates at start and leave at stop', () => {
    @Injectable()
    class OfficeGates {
      readonly openHour = 10;

      @GateHandler('work-hours')
      workHours(q: GateQuestion): boolean {
        return claim(q, 'hour') === this.openHour;
      }

      @GateHandler('mfa-recent')
      mfaRecent(q: GateQuestion): boolean {
        return claim(q, 'mfa') === true;
      }
    }
    const extension = lifecycleExtensions
      .list()
      .find((e) => e.name === 'leyyo.security.GateHandler');
    const detach = extension?.attach(new Container({ classes: [OfficeGates] }));
    const scope = { find: () => ({ hour: 10, mfa: true }) as never };
    assert.equal(gates.passes(['work-hours', 'mfa-recent'], scope), true);
    detach?.();
    assert.equal(gates.has('work-hours'), false);
  });

  test('[security-t57] names lists the gates, sorted', () => {
    gates.register('b-gate', () => true);
    gates.register('a-gate', () => true);
    testMatch.same(gates.names(), testMatch.someOf(['a-gate', 'b-gate']));
    testMatch.same([...gates.names()], [...gates.names()].sort());
  });

  test('[security-t187] an async gate fails where it is registered; a promise answered anyway fails the call, never passes it', () => {
    assert.throws(
      () => {
        gates.register('db-check', (async () => Promise.resolve(true)) as unknown as () => boolean);
      },
      testMatch.error({ code: 'leyyo.security.gate.async' }),
    );
    @Injectable()
    class DbGates {
      @GateHandler('db-owner')
      async owner(): Promise<boolean> {
        return Promise.resolve(false);
      }
    }
    const extension = lifecycleExtensions
      .list()
      .find((e) => e.name === 'leyyo.security.GateHandler');
    assert.throws(
      () => extension?.attach(new Container({ classes: [DbGates] })),
      testMatch.error({ code: 'leyyo.security.gate.async' }),
    );
    // A plain function that answers a promise is caught when it is asked.
    gates.register('thenable', () => Promise.resolve(false) as unknown as boolean);
    assert.throws(
      () => gates.passes(['thenable'], { find: () => undefined }),
      testMatch.error({ code: 'leyyo.security.gate.async' }),
    );
  });

  test('[security-t188] only true passes a gate; a truthy value that is not true closes it', () => {
    gates.register('truthy', () => 'yes' as unknown as boolean);
    gates.register('one', () => 1 as unknown as boolean);
    assert.equal(gates.passes(['truthy'], { find: () => undefined }), false);
    assert.equal(gates.passes(['one'], { find: () => undefined }), false);
    gates.register('open', () => true);
    assert.equal(gates.passes(['open'], { find: () => undefined }), true);
  });
});
