import { Config, Field, Secret } from '@leyyo/core';

/**
 * How the token of the caller is verified for `@Authenticate`. `SECURITY_JWT=off` refuses every
 * call that needs authentication; lists are separated by `;`. The key comes from
 * `SECURITY_JWT_JWKS_URL` (the key set of the identity provider) or `SECURITY_JWT_SECRET` (HS256).
 */
@Config('leyyo.security.JwtAuthConfig', { prefix: 'SECURITY_JWT', switchable: true })
export class JwtAuthConfig {
  /** The header read, `<scheme> <token>`. */
  @Field('text') header = 'Authorization';
  /** The scheme of the header. */
  @Field('text') scheme = 'Bearer';
  /**
   * Also takes the header from the query (`?--authorization=Bearer ...`), for WebSocket
   * upgrades. Off by default: tokens in URLs end up in access logs.
   */
  @Field('boolean') query = false;
  /** URL of the JSON Web Key Set of the identity provider; wins over `secret`. */
  @Field('string') jwksUrl = '';
  /** Time limit of fetching the key set. */
  @Field('integer') jwksTimeoutMs = 5000;
  /** Shared secret of HS256 tokens. */
  @Field('string') @Secret() secret = '';
  /** Accepted issuers (`iss`); empty: any. */
  @Field('List<text>') issuers: string[] = [];
  /** Accepted audiences (`aud`); empty: any. */
  @Field('List<text>') audiences: string[] = [];
  /** Accepted clients (`azp`, else `client_id`); empty: any. */
  @Field('List<text>') allowedClients: string[] = [];
  /** Accepted algorithms (`RS256;ES256`); empty: what the key allows. */
  @Field('List<text>') algorithms: string[] = [];
  /**
   * Accepted token types (the `typ` header, `application/` optional, any case), so an ID token or
   * another JWT of the identity provider is never taken for an access token (RFC 9068); empty: any.
   */
  @Field('List<text>') types: string[] = ['at+jwt'];
  /** Clock difference allowed for `exp`, `nbf` and `iat`. */
  @Field('integer') clockToleranceSeconds = 5;
  /**
   * The claim of the user groups written to `GROUPS` of leyyo/core; empty by default, since the
   * groups come with the permissions (`@LoadPermissions`).
   */
  @Field('string') groupsClaim = '';
}
