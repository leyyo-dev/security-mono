import { afterAll, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  AUTH_CLAIMS,
  compileHandler,
  config,
  Container,
  defineEndpoint,
  defineHost,
  Field,
  PipelineSettings,
  registry,
} from '@leyyo/core';
import { cache } from '@leyyo/cache';
import { CacheMemory } from '@leyyo/cache/testing';
import {
  Entity,
  entitySchema,
  entityStores,
  queryFilters,
  Repo,
  repositories,
  type QueryUse,
} from '@leyyo/entity';
import { MemoryEntityStore } from '@leyyo/entity/testing';
import {
  Authenticate,
  AuthorizeQuery,
  AuthorizeRecord,
  Owner,
  recordAccess,
} from '@leyyo/security';
import { securityEntity } from '@leyyo/security-entity';

const hostDef = defineHost({ fqn: 'security-entity-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'security-entity-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

registry.get(Authenticate).setCallback((ctx) => {
  ctx.set(AUTH_CLAIMS, (ctx.raw as Record<string, unknown> | undefined) ?? {});
  return true;
});

@Entity('security-entity-test.Note', { mode: 'current' })
class Note {
  @Field('text') id!: string;
  @Field('text') @Owner() owner!: string;
  @Field('object') acl?: { allowTokens?: string[] };
}

class NoteRepo extends Repo {
  constructor() {
    super(Note, { collection: 'notes', ids: 'given' });
  }
}

let notes: NoteRepo;

@Api()
@Authenticate()
class NoteApi {
  @Get('/notes')
  @AuthorizeQuery('see')
  async list(): Promise<string> {
    const page = await notes.list({}, { limit: 1, isConsistent: true });
    return `${page.items.map((n) => String(n['id'])).join(',')}/${String(page.pagination.total)}`;
  }

  @Get('/notes/:id')
  @AuthorizeRecord('see')
  async one(): Promise<string> {
    return (await notes.find('n2'))?.['id'] === undefined ? 'hidden' : 'found';
  }

  @Get('/notes/:id/write')
  @AuthorizeRecord('update')
  async write(): Promise<string> {
    // A write of `@leyyo/entity` asks with `write` (4.1.104); the installed one has no such use yet.
    const use = 'write' as string as QueryUse;
    const answer = await queryFilters.ask({ cls: Note, entity: 'security-entity-test.Note', use });
    return answer === undefined ? 'open' : 'filtered';
  }

  @Get('/all')
  async all(): Promise<string> {
    return String((await notes.list({}, { isConsistent: true })).pagination.total);
  }
}

function run(member: string, sub: string) {
  return compileHandler(NoteApi, member, {
    container: new Container({ classes: [NoteApi] }),
    pipeline: new PipelineSettings(),
  }).invoke({ sub });
}

beforeAll(async () => {
  // The ACL of the records is in a declared field here; `_auth` by default.
  config.load({
    sources: [
      {
        name: 'env',
        keys: () => ['SECURITY_RECORD_ALLOW_TOKENS'],
        get: (key) => (key === 'SECURITY_RECORD_ALLOW_TOKENS' ? 'acl.allowTokens' : undefined),
      },
    ],
  });
  await MemoryEntityStore.create().attach().connect();
  await CacheMemory.create().configure({ prefix: 'security-entity' }).attach().connect();
  notes = new NoteRepo();
  await notes.insert({ id: 'n1', owner: 'u1', acl: { allowTokens: ['x'] } });
  await notes.insert({ id: 'n2', owner: 'u2', acl: { allowTokens: ['x'] } });
  await notes.insert({ id: 'n3', owner: 'u1' });
  securityEntity.install();
  // The caller is the user of the token, with no ACL token: own records and open ones.
  recordAccess.useSubject(() => ({ user: 'u1' }));
});

afterAll(() => {
  entityStores.$testReset();
  cache.$testReset();
  repositories.$testReset();
  queryFilters.$testReset();
  entitySchema.$testReset();
  recordAccess.$testReset();
});

describe('[1.1] record rules on repositories', () => {
  test('[1.1.1] a list of @AuthorizeQuery reads only what the caller may see, paged', async () => {
    testMatch.like(await run('list', 'u1'), { ok: true, body: 'n1/2' });
    testMatch.like(await run('all', 'u1'), { ok: true, body: '3' });
  });

  test('[1.1.2] a read of @AuthorizeRecord does not find a record the caller may not see', async () => {
    testMatch.like(await run('one', 'u1'), { ok: true, body: 'hidden' });
  });

  test('[1.1.3] installed once', () => {
    assert.throws(
      () => {
        securityEntity.install();
      },
      testMatch.error({ code: 'leyyo.security.record.applier-set' }),
    );
  });
});

describe('[1.2] list indexes of the record ACL', () => {
  test('[1.2.1] every record collection gets a list index per token list of the config', () => {
    const notesPlan = entitySchema.plan().find((c) => c.collection === 'notes');
    const lists = (notesPlan?.indexes ?? []).filter((i) => i.isList === true);
    testMatch.same(
      lists.map((i) => i.fields),
      [['acl.allowTokens'], ['_auth.denyTokens'], ['_auth.inheritLineage'], ['_auth.lineage']],
    );
    testMatch.same(
      lists.map((i) => i.name),
      [
        'ix_notes_acl_allow_tokens',
        'ix_notes_auth_deny_tokens',
        'ix_notes_auth_inherit_lineage',
        'ix_notes_auth_lineage',
      ],
    );
  });

  test('[1.2.2] the plan text marks them as list indexes', () => {
    const text = entitySchema.format(entitySchema.plan());
    assert.match(text, /ix_notes_acl_allow_tokens +list \(acl\.allowTokens\)/);
    assert.match(text, /ix_notes_auth_lineage +list \(_auth\.lineage\)/);
  });
});

describe('[1.3] record rules on writes', () => {
  test('[1.3.1] a write of @AuthorizeRecord is filtered with its action', async () => {
    testMatch.like(await run('write', 'u1'), { ok: true, body: 'filtered' });
  });
});
