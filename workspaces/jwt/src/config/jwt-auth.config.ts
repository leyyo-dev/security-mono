import { Config, Field, Secret } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * How the token of the caller is verified for `@Authenticate`. `SECURITY_JWT=off` refuses every
 * call that needs authentication; lists are separated by `;`. The key comes from
 * `SECURITY_JWT_JWKS_URL` (the key set of the identity provider) or `SECURITY_JWT_SECRET` (HS256).
 */
@Config(FQN, { prefix: 'SECURITY_JWT', switchable: true })
export class JwtAuthConfig {
  /**
   * The header read, `<scheme> <token>`; only from the request's headers, never from the query: a
   * token in a URL ends up in access logs, proxy logs, browser history and `Referer` headers.
   */
  @Field('leyyo.core.PlainText')
  header = 'Authorization';
  /**
   * The scheme of the header.
   * @see RFC 6750
   */
  @Field('leyyo.core.PlainText')
  scheme = 'Bearer';
  /** URL of the JSON Web Key Set of the identity provider; wins over `secret`. */
  @Field('string')
  jwksUrl = '';
  /** Time limit of fetching the key set. */
  @Field('leyyo.core.Integer')
  jwksTimeoutMs = 5000;
  /** How long a fetched key set is used before it is fetched again (10 minutes). */
  @Field('leyyo.core.Integer')
  jwksCacheMaxAgeMs = 600_000;
  /**
   * How long after that the last good key set is still used while fetching it fails (the
   * identity provider is down); after it, tokens fail with 503 (1 hour).
   */
  @Field('leyyo.core.Integer')
  jwksStaleMaxAgeMs = 3_600_000;
  /** Shared secret of HS256 tokens, at least 32 bytes. */
  @Field('string')
  @Secret()
  secret = '';
  /** Accepted issuers (`iss`); required, empty (any) only on a local run (`IS_LOCAL`). */
  @Field('List<leyyo.core.PlainText>')
  issuers: string[] = [];
  /** Accepted audiences (`aud`); required, empty (any) only on a local run (`IS_LOCAL`). */
  @Field('List<leyyo.core.PlainText>')
  audiences: string[] = [];
  /** Accepted clients (`azp`, else `client_id`); empty: any. */
  @Field('List<leyyo.core.PlainText>')
  allowedClients: string[] = [];
  /**
   * Accepted algorithms (`RS256;ES256`). Empty: for a key set the asymmetric ones (`RS256`,
   * `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA`, `Ed25519`),
   * for the secret `HS256`, `HS384`, `HS512`; never `none`.
   */
  @Field('List<leyyo.core.PlainText>')
  algorithms: string[] = [];
  /**
   * Accepted token types (the `typ` header, `application/` optional, any case), so an ID token or
   * another JWT of the identity provider is never taken for an access token (RFC 9068); empty: any.
   * @see RFC 9068
   */
  @Field('List<leyyo.core.PlainText>')
  types: string[] = ['at+jwt'];
  /** Clock difference allowed for `exp`, `nbf` and `iat`. */
  @Field('leyyo.core.Integer')
  clockToleranceSeconds = 5;
  /**
   * The claim of the user groups written to `GROUPS` of leyyo/core; empty by default, since the
   * groups come with the permissions (`@LoadPermissions`).
   */
  @Field('string')
  groupsClaim = '';
  /**
   * The claim of the organization (tenant) written to `caller.tenantId`: `org_id` (Auth0, WorkOS),
   * `tid` (Entra ID), `organization` (Keycloak); empty by default: the token says none. A text, or
   * a list of one; a token whose claim is anything else, such as two organizations, is refused.
   */
  @Field('string')
  tenantClaim = '';
}
