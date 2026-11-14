import { afterEach, describe, expect, it } from 'vitest';
import { AUTH_CLAIMS, registry, type DeveloperError } from '@leyyo/core';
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
  it('[14.1.1] the owner, or open and not denied; the classification and the boundaries', async () => {
    useSubject();
    subject = {
      user: 'u1',
      tokens: ['editor~u1', 'editor~g1'],
      allowParents: ['f1'],
      denyParents: ['f9'],
      classifications: ['public', 'internal'],
      boundaries: [{ location: ['l1', 'l2'], customer: ['c1'] }, { location: ['l3'] }],
    };
    expect(await recordAccess.conditions('see', Voucher)).toEqual([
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
    expect(asked[0]).toMatchObject({ action: 'see', cls: Voucher });
    expect(asked[0]?.markers.owner).toBe('createdBy');
  });

  it('[14.1.2] without a user or tokens only the open records; one term is no OR', async () => {
    useSubject();
    subject = { boundaries: [{ location: ['l1'], region: ['r1'] }] };
    expect(await recordAccess.conditions('see', Voucher)).toEqual([
      {
        or: [
          [{ path: '_auth.allowTokens', op: 'undefined' }],
          [{ path: '_auth.allowTokens', op: 'empty-array' }],
        ],
      },
      { path: 'locationId', op: 'in', values: ['l1'] },
    ]);
  });

  it('[14.1.3] none, all, no classification, no term', async () => {
    useSubject();
    subject = 'none';
    expect(await recordAccess.conditions('see', Voucher)).toBe('none');
    subject = 'all';
    expect(await recordAccess.conditions('see', Voucher)).toBeUndefined();
    subject = { classifications: [] };
    expect(await recordAccess.conditions('see', Voucher)).toBe('none');
    subject = { boundaries: [] };
    expect(await recordAccess.conditions('see', Voucher)).toBe('none');
    subject = { boundaries: [{ location: [] }] };
    expect(await recordAccess.conditions('see', Voucher)).toBe('none');
    // A term on a model the record does not carry does not restrict it.
    subject = { boundaries: [{ location: ['l1'] }, { region: ['r1'] }] };
    expect(await recordAccess.conditions('see', Voucher)).toHaveLength(1);
  });

  it('[14.1.4] a subject source is needed, set once', async () => {
    await expect(recordAccess.conditions('see', Voucher)).rejects.toMatchObject({
      code: 'leyyo.security.record.no-subject',
    });
    useSubject();
    expect(() => {
      useSubject();
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.subject-set' }) as DeveloperError,
    );
  });

  it('[14.1.5] a class without markers is still ruled: the subject source and the ACL tokens', async () => {
    useSubject();
    subject = 'none';
    expect(await recordAccess.conditions('see', Plain)).toBe('none');
    expect(asked.some((q) => q.cls === Plain)).toBe(true);
    subject = 'all';
    expect(await recordAccess.conditions('see', Plain)).toBeUndefined();
    subject = { user: 'u1', tokens: ['viewer~u1'], classifications: ['public'] };
    expect(await recordAccess.conditions('see', Plain)).toEqual([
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
  it('[14.2.1] the action of the call for lists and for one record', async () => {
    expect(await run('list')).toMatchObject({ ok: true, body: 'see/-' });
    expect(await run('one')).toMatchObject({ ok: true, body: '-/update' });
    expect(recordAccess.actionOf('query')).toBeUndefined();
  });

  it('[14.2.2] at start, a source and an applier are needed', () => {
    expect(() => {
      recordAccess.verify();
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.no-subject' }) as DeveloperError,
    );
    useSubject();
    expect(() => {
      recordAccess.verify();
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.no-applier' }) as DeveloperError,
    );
    recordAccess.useApplier('test');
    recordAccess.verify();
  });

  it('[14.2.3] an action is needed', () => {
    expect(() => AuthorizeQuery(' ')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.no-action' }) as DeveloperError,
    );
  });
});
