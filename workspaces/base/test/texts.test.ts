import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { BaseError, DeveloperError, getFqn } from '@leyyo/core';
import * as security from '@leyyo/security';

const en = JSON.parse(
  readFileSync(new URL('../src/assets/i18n/en.json', import.meta.url), 'utf8'),
) as Record<string, Record<string, unknown>>;

describe('[5.1] en texts', () => {
  it('[5.1.1] every exported error class has a text', () => {
    const texts = en['leyyo.security.error'] ?? {};
    const exported: unknown[] = Object.values(security);
    const errors = exported.filter(
      (v): v is typeof BaseError =>
        typeof v === 'function' &&
        v.prototype instanceof BaseError &&
        !(v.prototype instanceof DeveloperError),
    );
    expect(errors.length).toBeGreaterThan(0);
    for (const error of errors) {
      expect(typeof texts[error.name] === 'string' && texts[error.name] !== '', error.name).toBe(
        true,
      );
    }
  });

  it('[5.1.2] every field operation is registered and has a text', () => {
    expect(getFqn(security.FieldOperationItems)).toBe('leyyo.security.FieldOperation');
    const texts = en['leyyo.security.FieldOperation'] ?? {};
    expect(Object.keys(texts).sort()).toEqual([...security.FieldOperationItems].sort());
  });
});
