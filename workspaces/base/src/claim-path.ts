/** Reads a claim of a token by its name or its dotted path. */
export interface ClaimPath {
  /**
   * The value at `path`: the claim of exactly this name (`https://acme.example/tier`), else a value
   * inside one. At every level the longest own name the rest of the path starts with is taken
   * first, so `https://acme.example/address.country` is `country` of the claim
   * `https://acme.example/address`; `undefined` when nothing is there.
   */
  read(claims: unknown, path: string): unknown;
}

class ClaimPathImpl implements ClaimPath {
  read(claims: unknown, path: string): unknown {
    if (typeof claims !== 'object' || claims === null) {
      return undefined;
    }
    const record = claims as Readonly<Record<string, unknown>>;
    for (let end = path.length; end > 0; end = path.lastIndexOf('.', end - 1)) {
      const name = path.slice(0, end);
      if (!Object.hasOwn(record, name)) {
        continue;
      }
      const value =
        end === path.length ? record[name] : this.read(record[name], path.slice(end + 1));
      if (value !== undefined) {
        return value;
      }
    }
    return undefined;
  }
}

/** Reads a claim by its name or its dotted path: `claimPath.read(claims, 'address.country')`. */
export const claimPath: ClaimPath = new ClaimPathImpl();
