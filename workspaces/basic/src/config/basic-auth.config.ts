import { Config, Field } from '@leyyo/core';

/**
 * How the `basic` scheme reads the caller's user and password. `SECURITY_BASIC=off` turns the
 * scheme off: its calls carry no credential of it.
 */
@Config('leyyo.security.BasicAuthConfig', { prefix: 'SECURITY_BASIC', switchable: true })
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
}
