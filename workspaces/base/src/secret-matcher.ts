import { createHash, timingSafeEqual } from 'node:crypto';

/**
 * Compares secrets (API keys, configured passwords, shared tokens) in constant time, for the
 * verifiers of the `api-key` and `basic` schemes. Both sides are hashed first, so the comparison
 * takes the same time whatever the secrets and their lengths are.
 */
export interface SecretMatcher {
  /** Whether the secret the caller gave equals the known one; constant time. */
  equals(given: string, known: string): boolean;
  /**
   * Whether the secret the caller gave has the known hash (`hash` of the secret, as stored);
   * constant time. Only for random secrets such as API keys: passwords of users are kept with a
   * password hash (argon2, bcrypt, scrypt), whose library compares them.
   */
  equalsHash(given: string, knownHash: string): boolean;
  /** The SHA-256 of the secret, hex: what is stored and looked up instead of an API key. */
  hash(secret: string): string;
}

class SecretMatcherImpl implements SecretMatcher {
  equals(given: string, known: string): boolean {
    return timingSafeEqual(this._digest(given), this._digest(known));
  }

  equalsHash(given: string, knownHash: string): boolean {
    return this.equals(this.hash(given), knownHash.toLowerCase());
  }

  hash(secret: string): string {
    return this._digest(secret).toString('hex');
  }

  private _digest(value: string): Buffer {
    return createHash('sha256').update(value, 'utf8').digest();
  }
}

/** Constant-time comparison of secrets. */
export const secretMatcher: SecretMatcher = new SecretMatcherImpl();
