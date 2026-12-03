import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { AUTH_CLAIMS, Output, type HandlerContext } from '@leyyo/core';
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
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('record-access-test');

const authenticate = (ctx: HandlerContext): boolean => {
  ctx.set(AUTH_CLAIMS, { sub: 'u1' });
  return true;
};
attachSecurity({ authenticate });

class Voucher {
  @Owner()
  createdBy!: string;
  @Parent()
  folder!: string;
  @Classification()
  tag!: string;
  @Boundary('location')
  locationId!: string;
  @Boundary('customer')
  customerId!: string;
}

class Plain {
  name!: string;
}

@Api()
@Authenticate()
class VoucherApi {
  @Get('/vouchers')
  @AuthorizeQuery('see')
  @Output('string')
  list(): string {
    return `${recordAccess.actionOf('query') ?? '-'}/${recordAccess.actionOf('record') ?? '-'}`;
  }

  @Get('/vouchers/:id')
  @AuthorizeRecord('update')
  @Output('string')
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
  attachSecurity({
    authenticate,
    recordSubject: (q) => {
      asked.push(q);
      return subject;
    },
  });
}

afterEach(() => {
  recordAccess.$testReset();
  attachSecurity({ authenticate });
  asked.length = 0;
  subject = {};
});

const notIn = (path: string, values: string[]) => ({
  or: [[{ path, op: 'undefined' }], [{ path, op: 'not-intersects', values }]],
});

describe('record conditions', () => {
  test('[security-t89] the owner, or open and not denied; the classification and the boundaries', async () => {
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

  test('[security-t90] without a user or tokens only the open records; one term is no OR', async () => {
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

  test('[security-t91] none, all, no classification, no term', async () => {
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

  test('[security-t92] the security provider must answer the subject', async () => {
    await assert.rejects(
      recordAccess.conditions('see', Voucher),
      testMatch.error({
        code: 'leyyo.security.provider.missing-hook',
      }),
    );
    useSubject();
    subject = 'all';
    assert.equal(await recordAccess.conditions('see', Voucher), undefined);
  });

  test('[security-t93] a class without markers is still ruled: the subject source and the ACL tokens', async () => {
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

describe('decorators', () => {
  test('[security-t94] the action of the call for lists and for one record', async () => {
    testMatch.like(await run('list'), { ok: true, body: 'see/-' });
    testMatch.like(await run('one'), { ok: true, body: '-/update' });
    assert.equal(recordAccess.actionOf('query'), undefined);
  });

  test('[security-t95] at start, a source and an applier are needed', () => {
    assert.throws(
      () => {
        recordAccess.verify();
      },
      testMatch.error({ code: 'leyyo.security.provider.missing-hook' }),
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

  test('[security-t182] the applier is set once', () => {
    recordAccess.useApplier('test');
    assert.throws(
      () => {
        recordAccess.useApplier('other');
      },
      testMatch.error({
        code: 'leyyo.security.record.applier-set',
        message: 'recordAccess.useApplier is set already',
      }),
    );
  });

  test('[security-t96] an action is needed', () => {
    assert.throws(
      () => AuthorizeQuery(' '),
      testMatch.error({ code: 'leyyo.security.record.no-action' }),
    );
  });
});
