import { ConfigValueError } from '@leyyo/core';
import { createHash } from 'node:crypto';
import { EncryptJWT, jwtDecrypt } from 'jose';

/** The shortest secret of the state cookie: the key of A256GCM. */
const MIN_SECRET_BYTES = 32;

/** What a strategy keeps in its session during one sign-in. */
export type SignInSession = Record<string, unknown>;

/**
 * The state of the sign-ins of a browser, carried in one cookie encrypted with A256GCM (a JWE of
 * `dir`): a strategy's session, so the callback finds the `state` and the PKCE verifier its start
 * wrote, on any instance of the service.
 * @internal
 */
export interface SignInState {
  /**
   * The session in the cookie value; empty for no cookie, one that cannot be decrypted (another
   * secret, changed by the client) or one that expired.
   */
  read(value: string | undefined, secret: string): Promise<SignInSession>;
  /**
   * The cookie value of the session, valid for `maxAgeSeconds`.
   * @throws {ConfigValueError} for a secret shorter than 32 bytes.
   */
  write(session: SignInSession, secret: string, maxAgeSeconds: number): Promise<string>;
}

class SignInStateImpl implements SignInState {
  async read(value: string | undefined, secret: string): Promise<SignInSession> {
    if (value === undefined || value === '' || secret === '') {
      return {};
    }
    try {
      const { payload } = await jwtDecrypt(value, this._key(secret), {
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
        requiredClaims: ['exp'],
      });
      const session = payload['session'];
      return typeof session === 'object' && session !== null && !Array.isArray(session)
        ? { ...(session as SignInSession) }
        : {};
    } catch {
      // A state the service cannot read is no state: the strategy refuses the callback itself.
      return {};
    }
  }

  async write(session: SignInSession, secret: string, maxAgeSeconds: number): Promise<string> {
    return new EncryptJWT({ session })
      .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
      .setIssuedAt()
      .setExpirationTime(`${String(maxAgeSeconds)}s`)
      .encrypt(this._key(secret));
  }

  /** The 256-bit key of the secret. */
  private _key(secret: string): Uint8Array {
    if (new TextEncoder().encode(secret).length < MIN_SECRET_BYTES) {
      throw new ConfigValueError({
        key: 'SECURITY_PASSPORT_SECRET',
        problem: `is shorter than ${String(MIN_SECRET_BYTES)} bytes`,
        hint: 'The state of a sign-in (its state value and PKCE verifier) is encrypted with it; a short secret can be guessed, and then a callback can be forged.',
        fix: 'Set SECURITY_PASSPORT_SECRET to a random value of at least 32 bytes (openssl rand -base64 48), the same on every instance.',
      });
    }
    return createHash('sha256').update(secret).digest();
  }
}

/** @internal */
export const signInState: SignInState = new SignInStateImpl();
