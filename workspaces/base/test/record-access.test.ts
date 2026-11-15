import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { AUTH_CLAIMS, registry } from '@leyyo/core';
import {
  Authenticate,
  AuthorizeQuery,
  AuthorizeRecord,
  Boundary,
  Classification,
  Owner,
  Parent,
  recordAccess,
  type RecordQuestion,
  type RecordSubject,
} from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('record-access-test');

registry.get(Authenticate).setCallback((ctx) => {
  ctx.set(AUTH_CLAIMS, { sub: 'u1' });
  return true;
});

class Voucher {
  @Owner() createdBy!: string;
  @Parent() folder!: string;
  @Classification() tag!: string;
  @Boundary('location') locationId!: string;
  @Boundary('customer') customerId!: string;
}

class Plain {
  name!: string;
}

@Api()
@Authenticate()
class VoucherApi {
  @Get('/vouchers')
  @AuthorizeQuery('see')
  list(): string {
    return `${recordAccess.actionOf('query') ?? '-'}/${recordAccess.actionOf('record') ?? '-'}`;
  }

  @Get('/vouchers/:id')
  @AuthorizeRecord('update')
  one(): string {
    return `${recordAccess.actionOf('query') ?? '-'}/${recordAccess.actionOf('record') ?? '-'}`;
  }
}

function run(member: string) {
  return invokeHandler(VoucherApi, member, {});
}

let subject: RecordSubject | 'all' | 'none' = {};
const asked: RecordQuestion[] = [];

function useSubject(): void {
  recordAccess.useSubject((q) => {
    asked.push(q);
    return subject;
  });
}

afterEach(() => {
  recordAccess.$testReset();
  asked.length = 0;
  subject = {};
});

const notIn = (path: string, values: string[]) => ({
  or: [[{ path, op: 'undefined' }], [{ path, op: 'not-intersects', values }]],
});

describe('[14.1] record conditions', () => {
  test('[14.1.1] the owner, or open and not denied; the classification and the boundaries', async () => {
    useSubject();
    subject = {
      user: 'u1',
      tokens: ['editor~u1', 'editor~g1'],
      allowParents: ['f1'],
      denyParents: ['f9'],
      classifications: ['public', 'internal'],
      boundaries: [{ location: ['l1', 'l2'], customer: ['c1'] }, { location: ['l3'] }],
    };
    testMatch.same(await recordAccess.conditions('see', Voucher), [
      {
        or: [
          [{ path: 'createdBy', op: 'eq', values: ['u1'] }],
          [
            {
              or: [
                [{ path: '_auth.allowTokens', op: 'undefined' }],
                [{ path: '_auth.allowTokens', op: 'empty-array' }],
                [
                  {
                    path: '_auth.allowTokens',
                    op: 'intersects',
                    values: ['editor~u1', 'editor~g1'],
                  },
                ],
                [{ path: '_auth.inheritLineage', op: 'intersects', values: ['f1'] }],
              ],
            },
            notIn('_auth.denyTokens', ['editor~u1', 'editor~g1']),
            notIn('_auth.lineage', ['f9']),
          ],
        ],
      },
      { path: 'tag', op: 'in', values: ['public', 'internal'] },
      {
        or: [
          [
            { path: 'locationId', op: 'in', values: ['l1', 'l2'] },
            { path: 'customerId', op: 'in', values: ['c1'] },
          ],
          [{ path: 'locationId', op: 'in', values: ['l3'] }],
        ],
      },
    ]);
    testMatch.like(asked[0], { action: 'see', cls: Voucher });
    assert.equal(asked[0]?.markers.owner, 'createdBy');
  });

  test('[14.1.2] without a user or tokens only the open records; one term is no OR', async () => {
    useSubject();
    subject = { boundaries: [{ location: ['l1'], region: ['r1'] }] };
    testMatch.same(await recordAccess.conditions('see', Voucher), [
      {
        or: [
          [{ path: '_auth.allowTokens', op: 'undefined' }],
          [{ path: '_auth.allowTokens', op: 'empty-array' }],
        ],
      },
      { path: 'locationId', op: 'in', values: ['l1'] },
    ]);
  });

  test('[14.1.3] none, all, no classification, no term', async () => {
    useSubject();
    subject = 'none';
    assert.equal(await recordAccess.conditions('see', Voucher), 'none');
    subject = 'all';
    assert.equal(await recordAccess.conditions('see', Voucher), undefined);
    subject = { classifications: [] };
    assert.equal(await recordAccess.conditions('see', Voucher), 'none');
    subject = { boundaries: [] };
    assert.equal(await recordAccess.conditions('see', Voucher), 'none');
    subject = { boundaries: [{ location: [] }] };
    assert.equal(await recordAccess.conditions('see', Voucher), 'none');
    // A term on a model the record does not carry does not restrict it.
    subject = { boundaries: [{ location: ['l1'] }, { region: ['r1'] }] };
    assert.equal((await recordAccess.conditions('see', Voucher))?.length, 1);
  });

  test('[14.1.4] a subject source is needed, set once', async () => {
    await assert.rejects(
      recordAccess.conditions('see', Voucher),
      testMatch.error({
        code: 'leyyo.security.record.no-subject',
      }),
    );
    useSubject();
    assert.throws(
      () => {
        useSubject();
      },
      testMatch.error({ code: 'leyyo.security.record.subject-set' }),
    );
  });

  test('[14.1.5] a class without markers is still ruled: the subject source and the ACL tokens', async () => {
    useSubject();
    subject = 'none';
    assert.equal(await recordAccess.conditions('see', Plain), 'none');
    assert.equal(
      asked.some((q) => q.cls === Plain),
      true,
    );
    subject = 'all';
    assert.equal(await recordAccess.conditions('see', Plain), undefined);
    subject = { user: 'u1', tokens: ['viewer~u1'], classifications: ['public'] };
    testMatch.same(await recordAccess.conditions('see', Plain), [
      {
        or: [
          [{ path: '_auth.allowTokens', op: 'undefined' }],
          [{ path: '_auth.allowTokens', op: 'empty-array' }],
          [{ path: '_auth.allowTokens', op: 'intersects', values: ['viewer~u1'] }],
        ],
      },
      notIn('_auth.denyTokens', ['viewer~u1']),
    ]);
  });
});

describe('[14.2] decorators', () => {
  test('[14.2.1] the action of the call for lists and for one record', async () => {
    testMatch.like(await run('list'), { ok: true, body: 'see/-' });
    testMatch.like(await run('one'), { ok: true, body: '-/update' });
    assert.equal(recordAccess.actionOf('query'), undefined);
  });

  test('[14.2.2] at start, a source and an applier are needed', () => {
    assert.throws(
      () => {
        recordAccess.verify();
      },
      testMatch.error({ code: 'leyyo.security.record.no-subject' }),
    );
    useSubject();
    assert.throws(
      () => {
        recordAccess.verify();
      },
      testMatch.error({ code: 'leyyo.security.record.no-applier' }),
    );
    recordAccess.useApplier('test');
    recordAccess.verify();
  });

  test('[14.2.3] an action is needed', () => {
    assert.throws(
      () => AuthorizeQuery(' '),
      testMatch.error({ code: 'leyyo.security.record.no-action' }),
    );
  });
});
