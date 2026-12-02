import { afterEach, beforeEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, provider, testResets } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { caller } from '@leyyo/caller';
import { OnJob, queues, Worker, workers } from '@leyyo/queue';
import { QueueMemory } from '@leyyo/queue/testing';
import { Authenticate } from '@leyyo/security';
import { jose, JwtSecurityProvider } from '@leyyo/security-jwt';

const SECRET = 'a-test-secret-of-at-least-32-bytes!!';
const ISS = 'https://id.leyyo.dev';
const AUD = 'orders';

/** An HS256 token of the user, valid for an hour unless `exp` is given. */
async function hs256(claims: jose.JWTPayload): Promise<string> {
  return new jose.SignJWT({ iss: ISS, aud: AUD, ...claims })
    .setProtectedHeader({ alg: 'HS256', typ: 'at+jwt' })
    .setIssuedAt()
    .setExpirationTime(claims.exp ?? '1h')
    .sign(new TextEncoder().encode(SECRET));
}

/** The users the worker ran for, in order. */
const ran: (string | undefined)[] = [];

@Worker()
class ReportWorker {
  @OnJob('reports.build-report')
  @Authenticate()
  build(): Promise<void> {
    ran.push(caller.userId);
    return Promise.resolve();
  }
}

let queue: QueueMemory;

beforeEach(async () => {
  ran.length = 0;
  provider.$testClear('security');
  JwtSecurityProvider.create()
    .attach()
    .settings.configure({
      secret: SECRET,
      issuers: [ISS],
      audiences: [AUD],
      clockToleranceSeconds: 0,
    });
  queue = QueueMemory.create().configure({}).attach();
  await queue.connect();
  await workers.mount({ workers: [ReportWorker] });
});

afterEach(async () => {
  await workers.stop();
  workers.$testReset();
  queues.$testReset();
  provider.$testClear('security');
  config.$testReset();
  await testResets.$testRun();
});

/** Adds a job with the headers, tried once, and waits for it; returns its state. */
async function run(headers: Readonly<Record<string, string>>): Promise<string | undefined> {
  const id = await queue.add('reports.build-report', { data: {}, headers, retries: 0 });
  await testTool.settle(30);
  return (await queue.findJob('reports.build-report', id))?.state;
}

describe('@Authenticate on a queue worker', () => {
  test('[security-t222] a job without a token is refused: the worker never runs and the job fails', async () => {
    assert.equal(await run({}), 'failed');
    testMatch.same(ran, []);
  });

  test('[security-t223] a job with an expired token is refused: the worker never runs and the job fails', async () => {
    const token = await hs256({ sub: 'u1', exp: Math.floor(Date.now() / 1000) - 1 });
    assert.equal(await run({ authorization: `Bearer ${token}` }), 'failed');
    testMatch.same(ran, []);
  });

  test('[security-t224] a job with a valid token passes and runs as the user of the token', async () => {
    const token = await hs256({ sub: 'u1' });
    assert.equal(await run({ Authorization: `Bearer ${token}` }), 'completed');
    testMatch.same(ran, ['u1']);
  });
});
