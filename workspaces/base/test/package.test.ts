import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';

describe('package', () => {
  test('[security-t63] loads', async () => {
    assert.notEqual(await import('@leyyo/security'), undefined);
  });
});
