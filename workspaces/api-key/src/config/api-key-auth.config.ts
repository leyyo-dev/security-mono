import { Config, Field } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * How the `api-key` scheme reads the caller's key. `SECURITY_API_KEY=off` turns the scheme off:
 * its calls carry no credential of it.
 */
@Config(FQN, { prefix: 'SECURITY_API_KEY', switchable: true })
export class ApiKeyAuthConfig {
  /** The header read. */
  @Field('leyyo.core.PlainText')
  header = 'Api-Key';
  /**
   * Also takes the key from the query parameter `apiKey`, for clients that cannot send headers.
   * Off by default: keys in URLs end up in access logs and browser histories; a warning is logged
   * at install when it is on.
   */
  @Field('boolean')
  query = false;
}
