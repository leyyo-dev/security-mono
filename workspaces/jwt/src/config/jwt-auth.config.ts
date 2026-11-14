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
  /** How long a fetched key set is used before it is fetched again (10 minutes). */
  @Field('integer') jwksCacheMaxAgeMs = 600_000;
  /**
   * How long after that the last good key set is still used while fetching it fails (the
   * identity provider is down); after it, tokens fail with 503 (1 hour).
   */
  @Field('integer') jwksStaleMaxAgeMs = 3_600_000;
  /** Shared secret of HS256 tokens, at least 32 bytes. */
  @Field('string') @Secret() secret = '';
  /** Accepted issuers (`iss`); required, empty (any) only on a local run (`IS_LOCAL`). */
  @Field('List<text>') issuers: string[] = [];
  /** Accepted audiences (`aud`); required, empty (any) only on a local run (`IS_LOCAL`). */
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
