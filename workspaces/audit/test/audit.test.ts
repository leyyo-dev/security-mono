import { afterEach, beforeEach, describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  asl,
  auditSignal,
  backgroundWork,
  BaseError,
  compileHandler,
  config,
  Container,
  defineEndpoint,
  defineHost,
  DeveloperError,
  errorReportHook,
  ForbiddenError,
  type HookTransport,
  isolateBackgroundWorkHost,
  lifecycleExtensions,
  logger,
  testResets,
} from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { caller, callerWriter } from '@leyyo/caller';
import { outboxes, outboxTargets } from '@leyyo/outbox';
import {
  audit,
  Audited,
  AuditHost,
  AuditUnavailableError,
  type AuditEvent,
  type AuditRecorded,
} from '@leyyo/security-audit';
import { auditOutbox } from '@leyyo/security-audit/outbox';

let batches: AuditRecorded[] = [];
/** What the receiver throws; it takes the events when it is undefined. */
let refusal: Error | undefined;

const events = (): AuditEvent[] => batches.flatMap((b) => b.events);

const receive = (): void => {
  audit.hook({
    recorded: (e) => {
      if (refusal !== undefined) {
        throw refusal;
      }
      batches.push(e);
    },
  });
};

const ran: string[] = [];

class Orders {
  @Audited('order.export', {
    kind: 'export',
    permission: 'orders:export',
    records: ([ids]) => (ids as string[]).map((id) => ({ entity: 'shop.Order', id })),
  })
  async export(ids: string[]): Promise<number> {
    await Promise.resolve();
    return ids.length;
  }

  @Audited('secret.reveal', {
    before: true,
    records: ([id]) => [{ entity: 'shop.Key', id: String(id) }],
  })
  async reveal(id: string): Promise<string> {
    await Promise.resolve();
    ran.push(id);
    if (id === 'broken') {
      throw new BaseError('Broken');
    }
    return `value-of-${id}`;
  }

  @Audited('order.count')
  count(): number {
    return 3;
  }

  @Audited('order.close', {
    records: () => {
      throw new BaseError('No names');
    },
  })
  close(): string {
    return 'closed';
  }

  @Audited('order.approve')
  approve(): Promise<void> {
    return Promise.reject(new ForbiddenError('Not yours'));
  }
}

const orders = new Orders();

const hostDef = defineHost({ fqn: 'audit-test.Api', context: 'http' });
const getDef = defineEndpoint({ fqn: 'audit-test.Get', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const Get = getDef.factory(() => getDef.decorate());

@Api()
class DoorController {
  @Get()
  closed(): string {
    throw new ForbiddenError('Closed');
  }

  @Get()
  broken(): string {
    throw new BaseError('Broken');
  }

  @Get()
  approve(): Promise<void> {
    return orders.approve();
  }
}

const call = (member: string): Promise<unknown> =>
  compileHandler(DoorController, member, {
    container: new Container({ classes: [DoorController] }),
  }).invoke({});

const asUser = <R>(work: () => R, userId = 'u-1'): R =>
  asl.run('http', () => {
    caller.set('userId', userId);
    caller.set('clientId', 'web');
    caller.set('tenantId', 'acme');
    caller.set('ip', '10.1.2.3');
    return work();
  });

beforeEach(() => {
  batches = [];
  refusal = undefined;
  ran.length = 0;
});

afterEach(async () => {
  await outboxes.stop();
  backgroundWork.$testReset();
  await testResets.$testRun();
});

describe('audit events', () => {
  test('[security-t401] a recorded event tells who, what, which records and from where', async () => {
    receive();
    asUser(() => {
      audit.record({
        action: 'order.cancel',
        records: [{ entity: 'shop.Order', id: 'o-1' }],
        reason: 'case 12',
      });
    });
    await audit.flush();
    testMatch.like(events(), [
      {
        action: 'order.cancel',
        outcome: 'succeeded',
        by: { user: 'u-1', client: 'web', tenant: 'acme' },
        address: '10.1.2.3',
        context: 'http',
        records: [{ entity: 'shop.Order', id: 'o-1' }],
        reason: 'case 12',
        sequence: 1,
      },
    ]);
    assert.match(events()[0]?.id ?? '', /^[0-9a-f-]{36}$/);
  });

  test('[security-t402] SECURITY_AUDIT_ADDRESS=false leaves the address out', async () => {
    config.load({ sources: [testTool.source({ SECURITY_AUDIT_ADDRESS: 'false' })] });
    receive();
    asUser(() => {
      audit.record({ action: 'order.cancel' });
    });
    await audit.flush();
    assert.equal(events().length, 1);
    assert.equal(events()[0]?.address, undefined);
  });

  test('[security-t403] without a receiver nothing is kept, and a wrong action is refused at once', () => {
    audit.record({ action: 'order.cancel' });
    assert.equal(audit.health.waiting, 0);
    assert.throws(
      () => {
        audit.record({ action: 'CancelOrder' });
      },
      (e: unknown) => e instanceof DeveloperError && e.message.includes('dot case'),
    );
  });

  test('[security-t404] an event names 1000 records and tells how many there were', async () => {
    receive();
    const records = Array.from({ length: 1_200 }, (_v, i) => ({
      entity: 'shop.Order',
      id: String(i),
    }));
    audit.record({ action: 'order.export', records });
    await audit.flush();
    assert.equal(events()[0]?.records?.length, 1_000);
    assert.equal(events()[0]?.recordCount, 1_200);
  });

  test('[security-t405] events a receiver did not take are sent again with the same ids', async () => {
    receive();
    refusal = new BaseError('down');
    audit.record({ action: 'order.cancel' });
    await audit.flush();
    testMatch.like(audit.health, { waiting: 1, failedWrites: 1, isFailing: true, lost: 0 });
    audit.record({ action: 'order.close' });
    refusal = undefined;
    await audit.flush();
    assert.deepEqual(
      events().map((e) => [e.action, e.sequence]),
      [
        ['order.cancel', 1],
        ['order.close', 2],
      ],
    );
    testMatch.like(audit.health, { waiting: 0, isFailing: false });
  });

  test('[security-t406] past the limit the oldest events are lost, told to the receiver and seen as a gap', async () => {
    config.load({ sources: [testTool.source({ SECURITY_AUDIT_MAX_WAITING: '2' })] });
    receive();
    for (const action of ['a.one', 'a.two', 'a.three']) {
      audit.record({ action });
    }
    await audit.flush();
    assert.equal(batches[0]?.lost, 1);
    assert.deepEqual(
      events().map((e) => e.sequence),
      [2, 3],
    );
    assert.equal(audit.health.lost, 1);
  });

  test('[security-t407] a stop hands over what waits, and counts what nobody takes as lost', async () => {
    receive();
    const host = new AuditHost();
    audit.record({ action: 'a.one' });
    await host.drain();
    assert.equal(events().length, 1);
    refusal = new BaseError('down');
    audit.record({ action: 'a.two' });
    await host.close();
    testMatch.like(audit.health, { waiting: 0, lost: 1 });
  });

  test('[security-t408] a transport gets the events on audit.recorded, and nothing is read from it', async () => {
    const sent: string[] = [];
    let isRead = false;
    const transport: HookTransport = {
      send: (channel) => {
        sent.push(channel);
        return Promise.resolve();
      },
      request: () => {
        isRead = true;
        return Promise.reject(new BaseError('one way'));
      },
      consume: () => {
        isRead = true;
        return Promise.reject(new BaseError('one way'));
      },
    };
    audit.hook(transport);
    audit.record({ action: 'a.one' });
    await audit.flush();
    assert.deepEqual(sent, ['audit.recorded']);
    assert.equal(isRead, false);
  });

  test('[security-t409] on an isolate host the call itself keeps the hand-over going', async () => {
    backgroundWork.use(isolateBackgroundWorkHost);
    receive();
    audit.record({ action: 'a.one' });
    await backgroundWork.settle();
    assert.equal(events().length, 1);
  });
});

describe('@Audited', () => {
  test('[security-t410] the end of a call is recorded, with its records and its target', async () => {
    receive();
    assert.equal(await asUser(() => orders.export(['o-1', 'o-2'])), 2);
    assert.equal(orders.count(), 3);
    assert.equal(orders.close(), 'closed');
    await audit.flush();
    testMatch.like(events(), [
      {
        action: 'order.export',
        kind: 'export',
        outcome: 'succeeded',
        target: 'Orders.export',
        permission: 'orders:export',
        records: [{ id: 'o-1' }, { id: 'o-2' }],
      },
      { action: 'order.count', outcome: 'succeeded' },
      { action: 'order.close', outcome: 'succeeded' },
    ]);
    assert.equal(events()[2]?.records, undefined);
  });

  test('[security-t411] before: the event is written first, and the end names it', async () => {
    receive();
    assert.equal(await orders.reveal('k-1'), 'value-of-k-1');
    assert.equal(events()[0]?.outcome, 'started');
    await assert.rejects(orders.reveal('broken'), { message: 'Broken' });
    await audit.flush();
    const [first, second, third, fourth] = events();
    assert.deepEqual(
      events().map((e) => e.outcome),
      ['started', 'started', 'succeeded', 'failed'],
    );
    assert.equal(third?.startedId, first?.id);
    assert.equal(fourth?.startedId, second?.id);
    assert.equal(fourth?.error, 'BaseError');
    assert.ok(!JSON.stringify(batches).includes('value-of'));
  });

  test('[security-t412] before: the method does not run when the event cannot be written', async () => {
    await assert.rejects(orders.reveal('k-1'), DeveloperError);
    receive();
    refusal = new BaseError('down');
    await assert.rejects(orders.reveal('k-1'), AuditUnavailableError);
    assert.deepEqual(ran, []);
  });

  test('[security-t413] the start warns when nothing takes the events', () => {
    const lines = logger.$testCapture();
    const extension = lifecycleExtensions.list().find((e) => e.name === 'leyyo.security.Audited');
    assert.ok(extension);
    extension.attach(new Container({ classes: [] }))();
    assert.ok(lines.some((l) => l.error?.message.includes('nothing takes the audit events')));
  });
});

describe('refused calls', () => {
  test('[security-t414] equal refusals are one event with a count; other errors are none', async () => {
    receive();
    for (let index = 0; index < 5; index++) {
      await call('closed');
    }
    await call('broken');
    await call('approve');
    await audit.flush();
    const refused = events().filter((e) => e.outcome === 'refused');
    testMatch.like(refused, [
      { action: 'order.approve', status: 403, error: 'ForbiddenError' },
      {
        action: 'access.refuse',
        kind: 'access',
        status: 403,
        count: 5,
        target: 'DoorController.closed',
      },
    ]);
    assert.equal(events().length, 2);
  });

  test('[security-t415] a flood from many callers stays bounded and pushes no event out', async () => {
    receive();
    audit.record({ action: 'order.cancel' });
    const error = (): ForbiddenError => new ForbiddenError('no');
    for (let index = 0; index < 1_500; index++) {
      asUser(
        () => {
          errorReportHook.report({ source: 'call', error: error(), status: 403, target: 'A.b' });
        },
        `u-${String(index)}`,
      );
    }
    assert.equal(audit.health.waiting, 1_002);
    await audit.flush();
    assert.equal(audit.health.lost, 0);
    assert.equal(events()[0]?.action, 'order.cancel');
    const rest = events().find((e) => e.count !== undefined);
    assert.deepEqual([rest?.count, rest?.by], [500, {}]);
  });
});

describe('what the packages of leyyo tell', () => {
  test('[security-t419] sign-ins and settings are recorded; refused ones fold and are no second event, and no event has the session id', async () => {
    auditSignal.report({ action: 'user.sign-in', kind: 'sign-in', user: 'before' });
    receive();
    await asl.run('http', async () => {
      callerWriter.set('sessionId', 'secret-session-id');
      auditSignal.report({ action: 'user.sign-in', kind: 'sign-in', user: 'u-1' });
      auditSignal.report({
        action: 'config.change',
        kind: 'configure',
        fields: ['orders.pageSize'],
      });
      auditSignal.report({ action: 'config.change', kind: 'configure', error: new Error('no') });
      for (let index = 0; index < 3; index++) {
        const error = new ForbiddenError();
        const target = 'passport.google';
        auditSignal.report({ action: 'user.sign-in', kind: 'sign-in', target, error });
        errorReportHook.report({ source: 'call', error, status: 403, target: 'A.b' });
      }
      await Promise.resolve();
    });
    await audit.flush();
    assert.deepEqual(
      events().map((e) => [e.action, e.outcome, e.by.user, e.error, e.status, e.count]),
      [
        ['user.sign-in', 'succeeded', 'u-1', undefined, undefined, undefined],
        ['config.change', 'succeeded', undefined, undefined, undefined, undefined],
        ['config.change', 'failed', undefined, 'Error', undefined, undefined],
        ['user.sign-in', 'refused', undefined, 'ForbiddenError', 403, 3],
      ],
    );
    assert.equal(JSON.stringify(events()).includes('secret-session-id'), false);
    assert.equal(new Set(events().map((e) => e.by.session)).size, 1);
    assert.equal(events()[0]?.by.session?.length, 22);
  });
});

describe('the outbox', () => {
  test('[security-t416] an event in a transaction reaches the receiver through the relay', async () => {
    assert.throws(() => audit.in({}), DeveloperError);
    const outbox = outboxes.attachMemory('main');
    auditOutbox.use();
    const committed: (() => unknown)[] = [];
    const tx = { afterCommit: (work: () => unknown) => committed.push(work) };
    await audit.in(tx).record({ action: 'order.approve' });
    assert.deepEqual(await outbox.stats(), { backlog: 0, parked: 0 });
    for (const work of committed) {
      await work();
    }
    assert.deepEqual(
      [await outbox.stats(), outboxTargets.has('audit')],
      [{ backlog: 1, parked: 0 }, true],
    );
    // Nobody takes it yet: it waits, and is not parked.
    await outbox.runOnce().catch(() => undefined);
    assert.deepEqual(await outbox.stats(), { backlog: 1, parked: 0 });
    receive();
    await vi.waitFor(async () => {
      await outbox.runOnce();
      testMatch.like(events(), [{ action: 'order.approve', outcome: 'succeeded' }]);
    });
    assert.equal(events()[0]?.sequence, undefined);
  });

  test('[security-t417] with an outbox @Audited and before: true write into it, whoever is down', async () => {
    const outbox = outboxes.attachMemory('main');
    auditOutbox.use();
    assert.equal(await orders.reveal('k-1'), 'value-of-k-1');
    assert.equal(await orders.export(['o-1']), 1);
    assert.deepEqual(await outbox.stats(), { backlog: 3, parked: 0 });
    assert.equal(audit.health.waiting, 0);
    receive();
    await outbox.runOnce();
    assert.deepEqual(
      events().map((e) => [e.action, e.outcome]),
      [
        ['secret.reveal', 'started'],
        ['secret.reveal', 'succeeded'],
        ['order.export', 'succeeded'],
      ],
    );
  });
});
