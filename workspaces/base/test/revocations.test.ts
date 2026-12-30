import { afterEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, hub, hubSigning, provider, revocationSignal, testResets } from '@leyyo/core';
import { MemoryHub } from '@leyyo/common-testing';
import { testMatch, testTool } from '@leyyo/core/testing';
import { revocations, SecurityProvider, SecuritySetup } from '@leyyo/security';

const HOUR_MS = 3_600_000;
const inAnHour = (): string => new Date(Date.now() + HOUR_MS).toISOString();

/** Keeps the grants it loaded, as the provider of an IAM does. */
class CachingProvider extends SecurityProvider {
  readonly native = undefined;
  readonly dropped: string[] = [];

  constructor(name: string | undefined) {
    super('caching', name);
  }

  override dropGrants(userId: string): void {
    this.dropped.push(userId);
  }
}

async function open(
  values: Record<string, string> = {},
  state: readonly unknown[] = [],
): Promise<MemoryHub> {
  config.load({
    sources: [testTool.source({ SECURITY_CAN_REVOKE_FROM_HUB: 'true', ...values })],
  });
  const central = MemoryHub.create();
  central.answer('security.revocations', () => ({ revocations: state }));
  hub.use(central.transport());
  await hub.start();
  return central;
}

afterEach(async () => {
  vi.useRealTimers();
  await hub.stop();
  hub.$testReset();
  hubSigning.$testReset();
  provider.$testClear('security');
  config.$testReset();
  await testResets.$testRun();
});

describe('the revocations of the hub', () => {
  test('[security-t424] off by default: nothing is listened to or asked', async () => {
    const central = await open({ SECURITY_CAN_REVOKE_FROM_HUB: 'false' });
    assert.equal(central.consumed.has('security.revoked'), false);
    assert.ok(!central.asked.some((a) => a.channel === 'security.revocations'));
  });

  test('[security-t425] every pod hears a revocation, and a pod that starts takes those that hold', async () => {
    const central = await open({}, [
      { kind: 'session', id: 's-before', until: inAnHour() },
      { kind: 'nonsense', id: 'x' },
      { kind: 'token', id: 't-before', until: inAnHour() },
    ]);
    assert.equal(central.consumed.get('security.revoked'), 'broadcast');
    // One of a wrong shape does not stop the ones after it.
    assert.equal(revocations.isRevoked('session', 's-before'), true);
    assert.equal(revocations.isRevoked('token', 't-before'), true);
    await central.publish('security.revoked', { kind: 'session', id: 's1', until: inAnHour() });
    assert.equal(revocations.isRevoked('session', 's1'), true);
    assert.equal(revocations.isRevoked('token', 's1'), false);
    // Of another service, or without its end: nothing.
    await central.publish('security.revoked', {
      service: 'another-service',
      kind: 'session',
      id: 's2',
      until: inAnHour(),
    });
    await central.publish('security.revoked', { kind: 'session', id: 's3' });
    assert.equal(revocations.isRevoked('session', 's2'), false);
    assert.equal(revocations.isRevoked('session', 's3'), false);
  });

  test('[security-t426] with a key of the hub, a revocation without a valid signature is dropped', async () => {
    const central = await open({ HUB_SIGNING_KEY: 'k'.repeat(32) });
    const revocation = { kind: 'session', id: 's1', until: inAnHour() };
    await central.publish('security.revoked', revocation);
    assert.equal(revocations.isRevoked('session', 's1'), false);
    await central.publish(
      'security.revoked',
      await hubSigning.sign('security.revoked', revocation, { current: 'k'.repeat(32) }),
    );
    assert.equal(revocations.isRevoked('session', 's1'), true);
  });

  test('[security-t427] revoked grants are dropped by the provider; a listener hears each one, also when another fails', async () => {
    const attached = new SecuritySetup(undefined, (_o, n) => new CachingProvider(n)).attach();
    const central = await open();
    const heard: string[] = [];
    revocations.onRevoked(() => Promise.reject(new Error('down')));
    const remove = revocations.onRevoked((r) => {
      heard.push(`${r.kind}:${r.id}`);
    });
    await central.publish('security.revoked', { kind: 'grants', id: 'u1' });
    testMatch.same(attached.dropped, ['u1']);
    testMatch.same(heard, ['grants:u1']);
    remove();
    await central.publish('security.revoked', { kind: 'grants', id: 'u2' });
    testMatch.same(heard, ['grants:u1']);
  });

  test('[security-t428] a revocation is forgotten some minutes after its tokens expired, never made shorter', async () => {
    const until = inAnHour();
    await revocations.$testApply({ kind: 'token', id: 't1', until });
    await revocations.$testApply({ kind: 'token', id: 't1', until: new Date().toISOString() });
    vi.useFakeTimers({ now: Date.parse(until) + 60_000, toFake: ['Date'] });
    assert.equal(revocations.isRevoked('token', 't1'), true);
    vi.setSystemTime(Date.parse(until) + 6 * 60_000);
    assert.equal(revocations.isRevoked('token', 't1'), false);
  });

  test('[security-t429] a pod keeps a bounded number of them; those that end last stay', async () => {
    const start = Date.now() + HOUR_MS;
    await open(
      {},
      Array.from({ length: 100_001 }, (_, index) => ({
        kind: 'session',
        id: `s${String(index)}`,
        until: new Date(start + index).toISOString(),
      })),
    );
    assert.equal(revocations.isRevoked('session', 's0'), false);
    assert.equal(revocations.isRevoked('session', 's100000'), true);
  });

  test('[security-t436] what keeps calls open hears a revoked session or token once it is refused; grants close nothing', async () => {
    const heard: string[] = [];
    const off = revocationSignal.listen({
      name: 'test',
      revoked: ({ kind, id }) => {
        heard.push(`${kind}:${id}:${String(revocations.isRevoked(kind, id))}`);
      },
    });
    const until = inAnHour();
    const central = await open({}, [{ kind: 'session', id: 's0', until }]);
    await central.publish('security.revoked', { kind: 'token', id: 't1', until });
    await central.publish('security.revoked', { kind: 'grants', id: 'u1' });
    off();
    testMatch.same(heard, ['session:s0:true', 'token:t1:true']);
  });
});
