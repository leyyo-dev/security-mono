import { Config, Field } from '@leyyo/core';

/** The settings of the token checks, read from `SECURITY_*`. */
@Config('leyyo.security.SecurityConfig', { prefix: 'SECURITY' })
export class SecurityConfig {
  /** `SECURITY_RESOURCE_ID`: the audience of this service, for `@AllowOwnAudience`. */
  @Field('string') resourceId = '';
  /** `SECURITY_ACR_LEVELS`: the `acr` values from the weakest to the strongest. */
  @Field('List<text>') acrLevels: string[] = ['low', 'medium', 'high'];
}
