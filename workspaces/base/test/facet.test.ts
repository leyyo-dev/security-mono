import { afterEach, describe, expect, it } from 'vitest';
import { asl, Field, GROUPS, PERMISSIONS, type DeveloperError } from '@leyyo/core';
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
  it('[8.1.1] without a resolver a facet is closed: hidden, not writable, may hide', () => {
    expect(facetResolution.hasResolver).toBe(false);
    const sees = fieldAccess.viewerOf(Payslip, {});
    expect(sees('name')).toBe(true);
    expect(sees('salary')).toBe(false);
    expect(fieldAccess.check(Payslip, undefined, { name: 'Ada', salary: 10 }, {})).toEqual([
      'salary',
    ]);
    expect(fieldAccess.mayHide(Payslip, 'salary')).toBe(true);
    expect(fieldAccess.mayHide(Payslip, 'name')).toBe(false);
  });

  it('[8.1.2] a resolver opens facets by data; the deny rules still win', () => {
    const asked: string[] = [];
    facetResolution.use(({ facet, operation, resource, scope }) => {
      asked.push(`${String(resource)}.${facet}.${operation}`);
      return (scope.find(PERMISSIONS) ?? []).includes(`${facet}:${operation}`);
    });
    asl.run('http', () => {
      asl.set(PERMISSIONS, ['salary:view', 'iban:view']);
      asl.set(GROUPS, ['contractors']);
      const sees = fieldAccess.viewerOf(Payslip);
      expect(sees('salary')).toBe(true);
      expect(sees('iban')).toBe(false);
      expect(fieldAccess.check(Payslip, { salary: 10 }, { salary: 12 })).toEqual(['salary']);
    });
    expect(asked).toContain('payslip.salary.view');
    expect(asked).toContain('payslip.salary.update');
  });

  it('[8.1.3] one resolver; a facet needs a name', () => {
    facetResolution.use(() => true);
    expect(() => {
      facetResolution.use(() => false);
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.facet.resolver-set' }) as DeveloperError,
    );
    expect(() => Facet('')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.facet.no-name' }) as DeveloperError,
    );
  });
});
