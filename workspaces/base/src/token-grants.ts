import { AUTH_CLAIMS } from '@leyyo/core';
import type { PermissionScope } from './permission-evaluation.ts';
import { securityArea } from './security-area.ts';

/**
 * The grants an identity provider put into the caller's token, read by the claims mapper of its
 * issuer: a neutral shape, the same for Keycloak, Auth0, Entra ID or any other issuer.
 */
export interface IssuerGrants {
  /** The `iss` of the token. */
  readonly issuer: string;
  readonly permissions: readonly string[];
  readonly roles: readonly string[];
  readonly groups: readonly string[];
}

/**
 * The grants of the caller's token, for the IAM: the default `@LoadPermissions` never takes them,
 * so the provider hands them over itself when it trusts them,
 * `loadPermissions(ctx) { return tokenGrants.of(ctx) ?? false; }`, or merges them with its own.
 */
export interface TokenGrants {
  /**
   * The grants of the verified claims of the call (`AUTH_CLAIMS`), read by the claims mapper of
   * their issuer (`claimsMapper` of the provider, `.security({ claimsMappers })`); `undefined`
   * without claims, without an `iss` or without a mapper for it. Read once per set of claims: a
   * renewed token (a WebSocket's second `auth`) is read again.
   */
  of(scope: PermissionScope): IssuerGrants | undefined;
}

class TokenGrantsImpl implements TokenGrants {
  private readonly _read = new WeakMap<object, IssuerGrants | undefined>();

  of(scope: PermissionScope): IssuerGrants | undefined {
    const claims = scope.find(AUTH_CLAIMS);
    if (claims === undefined) {
      return undefined;
    }
    if (this._read.has(claims)) {
      return this._read.get(claims);
    }
    const issuer = claims['iss'];
    const mapper =
      typeof issuer === 'string' && issuer !== ''
        ? securityArea.find()?.claimsMapper(issuer)
        : undefined;
    let grants: IssuerGrants | undefined;
    if (mapper !== undefined) {
      const read = mapper(claims);
      grants = Object.freeze({
        issuer: issuer as string,
        permissions: Object.freeze([...(read.permissions ?? [])]),
        roles: Object.freeze([...(read.roles ?? [])]),
        groups: Object.freeze([...(read.groups ?? [])]),
      });
    }
    this._read.set(claims, grants);
    return grants;
  }
}

/** The grants of the caller's token: `tokenGrants.of(ctx)`. */
export const tokenGrants: TokenGrants = new TokenGrantsImpl();
