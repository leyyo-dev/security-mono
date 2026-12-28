import { Config, Field, Secret } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * How `passportSignIn` keeps the state of a sign-in between its start and the callback of the
 * identity provider (the `state`, the PKCE verifier, the nonce a strategy writes to its session):
 * in a cookie, encrypted with a key of `SECURITY_PASSPORT_SECRET` (A256GCM), so no session store
 * is needed and every instance of the service can take the callback.
 */
@Config(FQN, { prefix: 'SECURITY_PASSPORT' })
export class PassportSignInConfig {
  /**
   * The secret the state cookie is encrypted with, at least 32 bytes; the same on every instance.
   * Without it a strategy that keeps a state (`state: true`, `pkce: true`) cannot sign in.
   */
  @Field('string')
  @Secret()
  secret = '';
  /** The name of the state cookie. */
  @Field('leyyo.core.PlainText')
  cookieName = 'leyyo-sign-in';
  /** The path of the state cookie: the sign-in routes under it. */
  @Field('leyyo.core.PlainText')
  cookiePath = '/';
  /**
   * `SameSite` of the state cookie: `lax` takes the redirect back from the identity provider (a
   * top-level `GET`); `none` is needed for a callback that is a cross-site `POST`
   * (`response_mode=form_post`, Sign in with Apple), and is always `Secure`.
   */
  @Field('leyyo.core.PlainText')
  cookieSameSite = 'lax';
  /** How long a started sign-in may take until its callback (10 minutes). */
  @Field('leyyo.core.Integer')
  stateMaxAgeSeconds = 600;
  /** The time limit of one step of a strategy (the token request of a callback). */
  @Field('leyyo.core.Integer')
  timeoutMs = 30_000;
}
