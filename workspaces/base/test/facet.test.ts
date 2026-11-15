import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { asl, Field, GROUPS, PERMISSIONS } from '@leyyo/core';
import { DenyView, Facet, facetResolution, fieldAccess, Resource } from '@leyyo/security';

@Resource('payslip')
class Payslip {
  @Field('string') name!: string;
  @Field('number') @Facet('salary') salary!: number;
  @Field('string') @Facet('iban') @DenyView({ group: ['contractors'] }) iban!: string;
}

afterEach(() => {
  facetResolution.$testReset();
});

describe('[8.1] facets', () => {
  test('[8.1.1] without a resolver a facet is closed: hidden, not writable, may hide', () => {
    assert.equal(facetResolution.hasResolver, false);
    const sees = fieldAccess.viewerOf(Payslip, {});
    assert.equal(sees('name'), true);
    assert.equal(sees('salary'), false);
    testMatch.same(fieldAccess.check(Payslip, undefined, { name: 'Ada', salary: 10 }, {}), [
      'salary',
    ]);
    assert.equal(fieldAccess.mayHide(Payslip, 'salary'), true);
    assert.equal(fieldAccess.mayHide(Payslip, 'name'), false);
  });

  test('[8.1.2] a resolver opens facets by data; the deny rules still win', () => {
    const asked: string[] = [];
    facetResolution.use(({ facet, operation, resource, scope }) => {
      asked.push(`${String(resource)}.${facet}.${operation}`);
      return (scope.find(PERMISSIONS) ?? []).includes(`${facet}:${operation}`);
    });
    asl.run('http', () => {
      asl.set(PERMISSIONS, ['salary:view', 'iban:view']);
      asl.set(GROUPS, ['contractors']);
      const sees = fieldAccess.viewerOf(Payslip);
      assert.equal(sees('salary'), true);
      assert.equal(sees('iban'), false);
      testMatch.same(fieldAccess.check(Payslip, { salary: 10 }, { salary: 12 }), ['salary']);
    });
    assert.ok(asked.includes('payslip.salary.view'));
    assert.ok(asked.includes('payslip.salary.update'));
  });

  test('[8.1.3] one resolver; a facet needs a name', () => {
    facetResolution.use(() => true);
    assert.throws(
      () => {
        facetResolution.use(() => false);
      },
      testMatch.error({ code: 'leyyo.security.facet.resolver-set' }),
    );
    assert.throws(() => Facet(''), testMatch.error({ code: 'leyyo.security.facet.no-name' }));
  });
});
