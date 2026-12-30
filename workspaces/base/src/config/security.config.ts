import { Config, Field } from '@leyyo/core';
import type { FieldAccessDefault } from '../field-access-default.ts';
import { FQN } from '../leyyo/namespace.ts';

/** The settings of the token checks, read from `SECURITY_*`. */
@Config(FQN, { prefix: 'SECURITY' })
export class SecurityConfig {
  /** `SECURITY_RESOURCE_ID`: the audience of this service, for `@AllowOwnAudience`. */
  @Field('string')
  resourceId = '';
  /** `SECURITY_ACR_LEVELS`: the `acr` values from the weakest to the strongest. */
  @Field('List<leyyo.core.PlainText>')
  acrLevels: string[] = ['low', 'medium', 'high'];
  /**
   * `SECURITY_IS_SUBLESS_MACHINE`: whether a token without `sub` is a machine's (a client with no
   * user); off by default, so a user's token of an identity provider that leaves `sub` out never
   * passes `@AllowM2m` or `@RequireM2m`. Turn it on only when the identity provider issues the
   * tokens of its clients without `sub`; a token whose `sub` equals its client (`azp`, else
   * `client_id`) is a machine's either way.
   */
  @Field('boolean')
  isSublessMachine = false;
  /**
   * `SECURITY_TRUSTED_ACTORS`: the services whose exchanged user tokens bring the `baggage` of the
   * call, by the `sub` of the token's outermost `act` claim (RFC 8693); empty by default, so only a
   * machine token brings it. The call stays the user's: nothing else reads this list. List only
   * services: a person who acts for another one has an `act` claim too.
   * @see RFC 8693 4.1
   */
  @Field('List<leyyo.core.PlainText>')
  trustedActors: string[] = [];
  /**
   * `SECURITY_FIELD_ACCESS_DEFAULT`: what an operation of a field without an allow rule for it is,
   * in every class that does not say it with `@FieldAccess({ default })`: `open` (the default) or
   * `deny`, so a field added later is refused until a rule allows it (nvl-1017). A key field
   * (`@Key`) stays open.
   */
  @Field('leyyo.security.FieldAccessDefault')
  fieldAccessDefault: FieldAccessDefault = 'open';
  /**
   * `SECURITY_CAN_REVOKE_FROM_HUB`: whether the central application may revoke sessions, tokens and
   * loaded grants through the hub (`revocations`); off by default, so its channel is not even
   * listened to.
   */
  @Field('boolean')
  canRevokeFromHub = false;
}
