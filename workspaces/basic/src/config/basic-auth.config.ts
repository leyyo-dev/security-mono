import { Config, Field } from '@leyyo/core';

/**
 * How the `basic` scheme reads the caller's user and password. `SECURITY_BASIC=off` turns the
 * scheme off: its calls carry no credential of it.
 */
@Config('leyyo.security.BasicAuthConfig', { prefix: 'SECURITY_BASIC', switchable: true })
export class BasicAuthConfig {
  /** The header read, `Basic <base64 of user:password>`. */
  @Field('leyyo.core.PlainText') header = 'Authorization';
}
