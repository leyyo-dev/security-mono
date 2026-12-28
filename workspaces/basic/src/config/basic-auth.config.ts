import { Config, Field } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * How the `basic` scheme reads the caller's user and password. `SECURITY_BASIC=off` turns the
 * scheme off: its calls carry no credential of it.
 */
@Config(FQN, { prefix: 'SECURITY_BASIC', switchable: true })
export class BasicAuthConfig {
  /** The header read, `Basic <base64 of user:password>`. */
  @Field('leyyo.core.PlainText')
  header = 'Authorization';
  /**
   * The realm of the challenge every 401 asks with (`WWW-Authenticate: Basic realm="api",
   * charset="UTF-8"`); a browser shows it in its sign-in box.
   * @see RFC 7617 2
   */
  @Field('leyyo.core.PlainText')
  realm = 'api';
  /**
   * `SECURITY_BASIC_PLAIN_TEXT_REASON`: why Basic credentials may come over plain HTTP here (a
   * network the deploy trusts end to end); with it such a call passes and one warning names the
   * reason. Unset, the default: a call whose credentials came in plain text is refused
   * (`PlainTextCredentialsError`, 403), judged by `requestTls` of `@leyyo/core` (security-7). A
   * developer machine (`IS_LOCAL`) only gets the warning.
   */
  @Field('leyyo.core.PlainText | undefined')
  plainTextReason: string | undefined;
}
