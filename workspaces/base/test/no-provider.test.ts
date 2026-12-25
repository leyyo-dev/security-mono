import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { config, Field, fieldGuard, Input, Output, testResets } from '@leyyo/core';
import { testMatch, testTool } from '@leyyo/core/testing';
import { CanUpdate, CanView, DenyView, Facet } from '@leyyo/security';
import { httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('no-provider-test');

class Employee {
  @Field('string')
  name!: string;
  @Field('leyyo.core.Integer | undefined')
  @CanView({ role: ['hr'] })
  @CanUpdate({ role: ['hr'] })
  salary?: number | undefined;
  @Field('string | undefined')
  @DenyView({ group: ['contractors'] })
  nationalId?: string | undefined;
  @Field('string | undefined')
  @Facet('iban')
  iban?: string | undefined;
}

@Api()
class EmployeeApi {
  @Get('/employee')
  @Input(Employee)
  @Output(Employee)
  get(): Employee {
    return Object.assign(new Employee(), {
      name: 'Ada',
      salary: 90_000,
      nationalId: '11111111110',
      iban: 'TR00',
    });
  }
}

afterEach(async () => {
  config.$testReset();
  await testResets.$testRun();
});

describe('an application without a security provider', () => {
  test('[security-t303] the field rules hold from the start: a field the caller is not allowed is left out', async () => {
    assert.equal(fieldGuard.hasHook, false);
    config.load({ sources: [testTool.source({})] });
    const app = testTool.lifecycle([EmployeeApi]);
    await app.start();
    try {
      assert.equal(fieldGuard.hasHook, true);
      const answer = await invokeHandler(EmployeeApi, 'get', { name: 'Ada' });
      // An anonymous caller is in no group, so the deny of nationalId does not match, as with a provider.
      testMatch.same(JSON.parse(JSON.stringify(answer.body)), {
        name: 'Ada',
        nationalId: '11111111110',
      });
    } finally {
      await app.stop();
    }
  });
});
