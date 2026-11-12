import { afterEach, describe, expect, it } from 'vitest';
import {
  AUTH_CLAIMS,
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  Injectable,
  lifecycleExtensions,
  PERMISSIONS,
  PipelineSettings,
  registry,
  type AnyClass,
  type DeveloperError,
} from '@leyyo/core';
import {
  Authenticate,
  Gate,
  GateHandler,
  gates,
  LoadPermissions,
  type GateQuestion,
} from '@leyyo/security';

const hostDef = defineHost({ fqn: 'gates-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'gates-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

type Raw = Record<string, unknown>;

registry.get(Authenticate).setCallback((ctx) => {
  ctx.set(AUTH_CLAIMS, (ctx.raw as Raw | undefined) ?? {});
  return true;
});
registry.get(LoadPermissions).setCallback((ctx) => {
  ctx.set(PERMISSIONS, ['report:export']);
  return true;
});

const claim = (q: GateQuestion, name: string): unknown => q.scope.find(AUTH_CLAIMS)?.[name];

@Api()
@Authenticate()
@LoadPermissions()
class GateApi {
  @Get('/export')
  @Gate('work-hours', 'mfa-recent')
  export(): string {
    return 'export';
  }
}

function run(member: string, raw: Raw, cls: AnyClass = GateApi) {
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: new PipelineSettings(),
  }).invoke(raw);
}

afterEach(() => {
  gates.$testReset();
});

describe('[12.1] gates', () => {
  it('[12.1.1] every gate of an endpoint must pass; the first closed one is named', async () => {
    gates.register('work-hours', (q) => claim(q, 'hour') === 10);
    gates.register('mfa-recent', (q) => claim(q, 'mfa') === true);
    expect(await run('export', { hour: 10, mfa: true })).toMatchObject({ ok: true });
    expect(await run('export', { hour: 22, mfa: true })).toMatchObject({
      status: 403,
      body: { name: 'leyyo.security.GateClosedError', params: { gate: 'work-hours' } },
    });
    expect(await run('export', { hour: 10 })).toMatchObject({
      body: { params: { gate: 'mfa-recent' } },
    });
  });

  it('[12.1.2] a gate reads what IAM granted; an evaluator asks with the action and resource', () => {
    const asked: GateQuestion[] = [];
    gates.register('owner-only', (q) => {
      asked.push(q);
      return q.scope.find(PERMISSIONS)?.includes('report:export') === true;
    });
    const scope = { find: () => ['report:export'] as never };
    expect(gates.passes(['owner-only'], scope, 'export', 'report')).toBe(true);
    expect(gates.passes([], scope)).toBe(true);
    expect(asked[0]).toMatchObject({ gate: 'owner-only', action: 'export', resource: 'report' });
  });

  it('[12.1.3] an unknown gate fails at start and when asked; a name is registered once', () => {
    gates.register('work-hours', () => true);
    expect(() => {
      gates.verify();
    }).toThrow(expect.objectContaining({ code: 'leyyo.security.gate.unknown' }) as DeveloperError);
    expect(() => gates.passes(['nope'], { find: () => undefined })).toThrow(
      expect.objectContaining({ code: 'leyyo.security.gate.unknown' }) as DeveloperError,
    );
    expect(() => {
      gates.register('work-hours', () => true);
    }).toThrow(expect.objectContaining({ code: 'leyyo.security.gate.gate-set' }) as DeveloperError);
    expect(() => Gate()).toThrow(
      expect.objectContaining({ code: 'leyyo.security.gate.no-name' }) as DeveloperError,
    );
  });

  it('[12.1.4] @GateHandler methods become gates at start and leave at stop', () => {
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
    expect(gates.passes(['work-hours', 'mfa-recent'], scope)).toBe(true);
    detach?.();
    expect(gates.has('work-hours')).toBe(false);
  });

  it('[12.1.5] names lists the gates, sorted', () => {
    gates.register('b-gate', () => true);
    gates.register('a-gate', () => true);
    expect(gates.names()).toEqual(expect.arrayContaining(['a-gate', 'b-gate']));
    expect([...gates.names()]).toEqual([...gates.names()].sort());
  });
});
