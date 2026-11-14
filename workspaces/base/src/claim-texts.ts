/** Reads the text values of a claim of a token. */
class ClaimTexts {
  /**
   * The texts of a claim value: a text alone, or the texts of a list; empty texts and values of
   * other types are left out (`'a'` → `['a']`, `['a', 1, '']` → `['a']`, `undefined` → `[]`).
   */
  of(value: unknown): readonly string[] {
    if (typeof value === 'string') {
      return value === '' ? [] : [value];
    }
    return Array.isArray(value)
      ? value.filter((v): v is string => typeof v === 'string' && v !== '')
      : [];
  }
}

/** Reads the text values of a claim: `claimTexts.of(claims['aud'])`. */
export const claimTexts = new ClaimTexts();
