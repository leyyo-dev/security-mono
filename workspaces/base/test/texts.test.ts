import { readFileSync } from 'node:fs';
import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { BaseError, DeveloperError, getFqn } from '@leyyo/core';
import * as security from '@leyyo/security';

const en = JSON.parse(
  readFileSync(new URL('../src/assets/i18n/en.json', import.meta.url), 'utf8'),
) as Record<string, Record<string, unknown>>;

describe('en texts', () => {
  test('[security-t116] every exported error class has a text', () => {
    const texts = en['leyyo.security.error'] ?? {};
    const exported: unknown[] = Object.values(security);
    const errors = exported.filter(
      (v): v is typeof BaseError =>
        typeof v === 'function' &&
        v.prototype instanceof BaseError &&
        !(v.prototype instanceof DeveloperError),
    );
    assert.ok(errors.length > 0);
    for (const error of errors) {
      assert.equal(
        typeof texts[error.name] === 'string' && texts[error.name] !== '',
        true,
        error.name,
      );
    }
  });

  test('[security-t117] every field operation is registered and has a text', () => {
    assert.equal(getFqn(security.FieldOperationItems), 'leyyo.security.FieldOperation');
    const texts = en['leyyo.security.FieldOperation'] ?? {};
    testMatch.same(Object.keys(texts).sort(), [...security.FieldOperationItems].sort());
  });
});
