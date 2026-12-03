import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  AUTH_CLAIMS,
  AUTH_SCHEME,
  compileHandler,
  Container,
  Field,
  fieldGuard,
  lifecycleExtensions,
  logger,
  NoInput,
  Output,
  pipeline,
  PipelineSettings,
  registry,
  ROLES,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import { testMatch } from '@leyyo/core/testing';
import {
  Authenticate,
  CanView,
  CredentialsInvalidError,
  DenyUpdate,
  DenyView,
  Public,
  ReadCaller,
} from '@leyyo/security';
import { attachSecurity, httpFixture, type SecurityAnswers } from './support.ts';

const { Api, Get, Post } = httpFixture('read-caller-test');

/** The raw input of a call: its bearer token, if any. */
interface Raw {
  readonly token?: string;
}

/** Who each token is; any other token is refused by the scheme. */
const TOKENS: Readonly<Record<string, string>> = { 'staff-token': 'staff', 'guest-token': 'guest' };

/** How many credentials the scheme verified, to see that nothing is read twice. */
let verified = 0;

/** A bearer scheme over the tokens: the caller's role is its name, unless IAM grants roles. */
function attach(answers: SecurityAnswers = {}): void {
  attachSecurity(answers, {
    defaultSchemes: ['bearer'],
    schemes: {
      bearer: {
        extract: (ctx) => (ctx.raw as Raw | undefined)?.token,
        verify: (token, ctx) => {
          verified++;
          const sub = TOKENS[token];
          if (sub === undefined) {
            throw new CredentialsInvalidError();
          }
          ctx.set(AUTH_CLAIMS, { sub });
          ctx.set(ROLES, [sub]);
        },
      },
    },
  });
}

/** A bike repair of a Velo shop; the mechanic's note is for the staff only. */
class Repair {
  @Field('string')
  id!: string;
  @Field('string | undefined')
  @CanView({ role: ['staff'] })
  note?: string;
}

const repair = (): Repair => Object.assign(new Repair(), { id: 'r-1', note: 'chain worn' });

@Api()
class RepairApi {
  @Get('/repairs/open')
  @Public()
  @Output(Repair)
  open(): Repair {
    return repair();
  }

  @Get('/repairs/signed')
  @Authenticate()
  @Output(Repair)
  signed(): Repair {
    return repair();
  }

  @Get('/repairs/who')
  @Public()
  @NoInput()
  @Output('string')
  who(_input: undefined, ctx: HandlerContext): string {
    return ctx.find(AUTH_SCHEME) ?? 'nobody';
  }
}

/** Runs a route with `ReadCaller` in the app's pipeline, as the start adds it. */
function run(member: string, raw: Raw | undefined, cls: AnyClass = RepairApi) {
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: new PipelineSettings().use(registry.get(ReadCaller)),
  }).invoke(raw);
}

/** A bearer scheme that proves who the caller is and writes no grants: only IAM gives them. */
function attachWithoutGrants(answers: SecurityAnswers = {}): void {
  attachSecurity(answers, {
    defaultSchemes: ['bearer'],
    schemes: {
      bearer: {
        extract: (ctx) => (ctx.raw as Raw | undefined)?.token,
        verify: (token, ctx) => {
          const sub = TOKENS[token];
          if (sub === undefined) {
            throw new CredentialsInvalidError();
          }
          ctx.set(AUTH_CLAIMS, { sub });
        },
      },
    },
  });
}

/** A ride of a bike-share app; the rider's rating and the fleet note are not for blocked riders. */
class Ride {
  @Field('string')
  id!: string;
  @Field('number | undefined')
  @DenyView({ role: ['blocked'] })
  rating?: number;
  @Field('string | undefined')
  @DenyView({ group: ['suspended'] })
  fleetNote?: string;
  @Field('string | undefined')
  @DenyUpdate({ role: ['blocked'] })
  comment?: string;
}

const ride = (): Ride =>
  Object.assign(new Ride(), { id: 'd-1', rating: 5, fleetNote: 'dock 4', comment: 'smooth' });

@Api()
class RideApi {
  @Get('/rides/open')
  @Public()
  @Output(Ride)
  open(): Ride {
    return ride();
  }

  @Post('/rides/comment')
  @Public()
  @NoInput()
  @Output(Ride)
  comment(): Ride {
    // What a repository of @leyyo/entity asks before it writes.
    const before = ride();
    fieldGuard.authorizeWrite(Ride, before, { comment: 'bumpy' });
    return Object.assign(before, { comment: 'bumpy' });
  }
}

afterEach(() => {
  verified = 0;
});

describe('ReadCaller', () => {
  test('[security-t192] on a @Public route the staff reads its note, everyone else gets it without the note and no refusal', async () => {
    attach();
    testMatch.like(await run('open', { token: 'staff-token' }), {
      ok: true,
      body: { id: 'r-1', note: 'chain worn' },
    });
    for (const raw of [undefined, { token: 'guest-token' }]) {
      const result = await run('open', raw);
      assert.equal(result.ok, true);
      assert.deepEqual(result.body, { id: 'r-1' });
    }
  });

  test('[security-t193] a refused credential on a @Public route is a call without a caller, not a 401', async () => {
    attach();
    const result = await run('open', { token: 'forged-token' });
    assert.equal(result.ok, true);
    assert.deepEqual(result.body, { id: 'r-1' });
    assert.equal(verified, 1);
    testMatch.like(await run('who', { token: 'forged-token' }), { ok: true, body: 'nobody' });
    testMatch.like(await run('who', { token: 'staff-token' }), { ok: true, body: 'bearer' });
  });

  test('[security-t194] runs after @Authenticate and reads nothing again; a secured route still refuses without a token', async () => {
    attach();
    const plan = compileHandler(RepairApi, 'signed', {
      container: new Container({ classes: [RepairApi] }),
      pipeline: new PipelineSettings().use(registry.get(ReadCaller)),
    });
    assert.deepEqual(
      plan.middleware.map((m) => m.def.fqn),
      ['leyyo.security.Authenticate', 'leyyo.security.ReadCaller'],
    );
    testMatch.like(await run('signed', { token: 'staff-token' }), {
      ok: true,
      body: { note: 'chain worn' },
    });
    assert.equal(verified, 1);
    testMatch.like(await run('signed', undefined), { status: 401 });
  });

  test('[security-t195] loads the grants when the provider answers loadPermissions; IAM down fails nothing', async () => {
    attach({ loadPermissions: () => ({ roles: ['staff'] }) });
    testMatch.like(await run('open', { token: 'guest-token' }), {
      ok: true,
      body: { note: 'chain worn' },
    });
    attach({
      loadPermissions: () => {
        throw new CredentialsInvalidError();
      },
    });
    const result = await run('open', { token: 'guest-token' });
    assert.equal(result.ok, true);
    assert.deepEqual(result.body, { id: 'r-1' });
  });

  test('[security-t211] on a @Public route a deny field rule meeting grants never loaded hides the field, answers 200 and warns once', async () => {
    const cases: readonly SecurityAnswers[] = [
      // No loadPermissions: ReadCaller reads the caller and loads no grants.
      {},
      // IAM down: loadPermissions throws, the call goes on without grants.
      {
        loadPermissions: () => {
          throw new CredentialsInvalidError();
        },
      },
    ];
    for (const answers of cases) {
      attachWithoutGrants(answers);
      const lines = logger.$testCapture();
      let result: Awaited<ReturnType<typeof run>>;
      try {
        result = await run('open', { token: 'guest-token' }, RideApi);
      } finally {
        logger.$testReset();
      }
      assert.equal(result.ok, true);
      assert.deepEqual(result.body, { id: 'd-1', comment: 'smooth' });
      const warned = lines.filter(
        (l) => l.level === 'warn' && l.message.startsWith('grants of the caller not loaded'),
      );
      // Two fields denied, one warning for the call, with the scheme, no personal id and no grants.
      assert.equal(warned.length, 1);
      testMatch.like(warned[0], { fields: { scheme: 'bearer' } });
      assert.equal((warned[0]?.fields as Record<string, unknown>)['caller'], undefined);
      // Anonymous: no caller, nothing to deny by, the fields show.
      testMatch.like(await run('open', undefined, RideApi), {
        ok: true,
        body: { rating: 5, fleetNote: 'dock 4' },
      });
    }
  });

  test('[security-t212] on a @Public route a deny field rule meeting grants never loaded refuses the write with a 403', async () => {
    attachWithoutGrants({
      loadPermissions: () => {
        throw new CredentialsInvalidError();
      },
    });
    testMatch.like(await run('comment', { token: 'guest-token' }, RideApi), {
      ok: false,
      status: 403,
      error: { params: { fields: ['comment'] } },
    });
    // With the grants loaded and no denied role, the write passes.
    attachWithoutGrants({ loadPermissions: () => ({ roles: ['rider'] }) });
    testMatch.like(await run('comment', { token: 'guest-token' }, RideApi), {
      ok: true,
      body: { comment: 'bumpy' },
    });
  });

  test('[security-t196] the start adds it to the app pipeline once, after the middleware the app added', async () => {
    const before = [...pipeline.middleware];
    pipeline.$testReset();
    try {
      pipeline.use(registry.get(Authenticate));
      const extension = lifecycleExtensions
        .list()
        .find((e) => e.name === 'leyyo.security.Authenticate');
      await extension?.bootstrap?.();
      await extension?.bootstrap?.();
      assert.deepEqual(
        pipeline.middleware.map((m) => m.def.fqn),
        ['leyyo.security.Authenticate', 'leyyo.security.ReadCaller'],
      );
    } finally {
      pipeline.$testReset();
      for (const m of before) {
        pipeline.use(m.def, m.options);
      }
    }
  });
});
