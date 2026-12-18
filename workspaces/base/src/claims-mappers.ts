import { DeveloperError } from '@leyyo/core';
import { claimTexts } from './claim-texts.ts';
import type { CallerGrants } from './security-provider.ts';

/**
 * Reads the grants an identity provider put into its token (roles, permissions, groups) into the
 * neutral shape of `CallerGrants`; one per issuer (`.security({ claimsMappers })`). It only reads:
 * what the grants are worth is the business of the provider's `loadPermissions` (the IAM).
 */
export type ClaimsMapper = (claims: Readonly<Record<string, unknown>>) => CallerGrants;

/** How the Keycloak mapper reads a token. */
export interface KeycloakClaimsOptions {
  /**
   * The clients of `resource_access` whose roles are read; all of them when left out, none with
   * `[]`.
   */
  readonly clients?: readonly string[];
  /**
   * The client of this service: its roles keep their bare name (`editor`); the roles of every
   * other client are named `<client>:<role>` (`billing:viewer`), so two clients' roles never mix.
   */
  readonly ownClient?: string;
  /** Where the client roles go: `roles` (by default) or `permissions`. */
  readonly clientRolesAs?: 'roles' | 'permissions';
  /** Whether the realm roles (`realm_access.roles`) are read; `true` by default. */
  readonly hasRealmRoles?: boolean;
  /**
   * The claim of the group mapper of the client scope (`groups` by default, full paths such as
   * `/staff/editors` unless the mapper turns them off); `''` reads no groups.
   */
  readonly groupsClaim?: string;
}

/** How the Auth0 mapper reads a token. */
export interface Auth0ClaimsOptions {
  /**
   * The claim of the roles, which Auth0 adds only through an Action, under a namespace
   * (`https://acme.example/roles`); no roles when left out.
   */
  readonly rolesClaim?: string;
  /** The claim of the groups, namespaced like the roles; no groups when left out. */
  readonly groupsClaim?: string;
}

/**
 * Where the generic mapper finds each list: a claim name, tried whole first (namespaced claims
 * such as `https://acme.example/roles` hold dots), then as a dotted path (`realm_access.roles`).
 * A list read from several claims joins them.
 */
export interface ClaimPaths {
  readonly permissions?: string | readonly string[];
  readonly roles?: string | readonly string[];
  readonly groups?: string | readonly string[];
}

/**
 * The claims mappers of the identity providers that put grants into their tokens, for
 * `.security({ claimsMappers: { [issuer]: claimsMappers.keycloak() } })`.
 */
export interface ClaimsMappers {
  /**
   * Keycloak: the realm roles (`realm_access.roles`) and the client roles (`resource_access.<client>.roles`)
   * as roles, the groups of the group mapper (`groups`), and the permissions of a requesting
   * party token (`authorization.permissions`: `<rsname>` or `<rsname>:<scope>` per scope).
   */
  keycloak(options?: KeycloakClaimsOptions): ClaimsMapper;
  /**
   * Auth0: the `permissions` claim of RBAC ("Add Permissions in the Access Token") as permissions,
   * as they are (`read:orders`); roles and groups from the namespaced claims an Action adds.
   */
  auth0(options?: Auth0ClaimsOptions): ClaimsMapper;
  /**
   * Microsoft Entra ID: the app roles (`roles`) and the group ids (`groups`). A token with too
   * many groups carries none (the overage claim `_claim_names`) and is refused as a setup mistake,
   * never read as a caller without groups: a deny rule on a group would pass.
   * @see https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference
   */
  entra(): ClaimsMapper;
  /** Any other issuer: the claims that hold each list. */
  paths(paths: ClaimPaths): ClaimsMapper;
}

class ClaimsMappersImpl implements ClaimsMappers {
  keycloak(options: KeycloakClaimsOptions = {}): ClaimsMapper {
    const groupsClaim = options.groupsClaim ?? 'groups';
    return (claims) => {
      const roles: string[] = [];
      const permissions: string[] = [];
      if (options.hasRealmRoles !== false) {
        roles.push(...claimTexts.of(this._at(claims, 'realm_access.roles')));
      }
      const clientRoles = options.clientRolesAs === 'permissions' ? permissions : roles;
      for (const [client, access] of Object.entries(this._record(claims['resource_access']))) {
        if (options.clients !== undefined && !options.clients.includes(client)) {
          continue;
        }
        for (const role of claimTexts.of(this._record(access)['roles'])) {
          clientRoles.push(client === options.ownClient ? role : `${client}:${role}`);
        }
      }
      const authorization = this._record(claims['authorization'])['permissions'];
      for (const entry of Array.isArray(authorization) ? authorization : []) {
        const resource = this._record(entry)['rsname'];
        if (typeof resource !== 'string' || resource === '') {
          continue;
        }
        const scopes = claimTexts.of(this._record(entry)['scopes']);
        permissions.push(
          ...(scopes.length === 0 ? [resource] : scopes.map((s) => `${resource}:${s}`)),
        );
      }
      return this._grants(
        permissions,
        roles,
        groupsClaim === '' ? [] : claimTexts.of(claims[groupsClaim]),
      );
    };
  }

  auth0(options: Auth0ClaimsOptions = {}): ClaimsMapper {
    return (claims) =>
      this._grants(
        claimTexts.of(claims['permissions']),
        options.rolesClaim === undefined ? [] : claimTexts.of(claims[options.rolesClaim]),
        options.groupsClaim === undefined ? [] : claimTexts.of(claims[options.groupsClaim]),
      );
  }

  entra(): ClaimsMapper {
    return (claims) => {
      if ('groups' in this._record(claims['_claim_names']) || claims['hasgroups'] === true) {
        throw new DeveloperError(
          'leyyo.security.claims.groups-overage',
          'The Entra ID token names more groups than it can carry',
          {
            issuer: typeof claims['iss'] === 'string' ? claims['iss'] : undefined,
            hint: 'Above 200 groups (6 in an implicit flow) Entra ID leaves the groups out and points to Microsoft Graph instead; read as no groups, a rule that denies a group would let its members through.',
            fix: 'In the app registration, emit only the groups assigned to the application (groupMembershipClaims: "ApplicationGroup"), or use app roles instead of groups.',
          },
        );
      }
      return this._grants([], claimTexts.of(claims['roles']), claimTexts.of(claims['groups']));
    };
  }

  paths(paths: ClaimPaths): ClaimsMapper {
    const read = (
      claims: Readonly<Record<string, unknown>>,
      names: string | readonly string[] | undefined,
    ): string[] =>
      (typeof names === 'string' ? [names] : (names ?? [])).flatMap((n) =>
        claimTexts.of(this._at(claims, n)),
      );
    return (claims) =>
      this._grants(
        read(claims, paths.permissions),
        read(claims, paths.roles),
        read(claims, paths.groups),
      );
  }

  /** The claim of the name as it is, else of the dotted path. */
  private _at(claims: Readonly<Record<string, unknown>>, name: string): unknown {
    if (name in claims) {
      return claims[name];
    }
    let value: unknown = claims;
    for (const part of name.split('.')) {
      value = this._record(value)[part];
    }
    return value;
  }

  /** The value as an object to read, empty when it is none (a list, a text, `null`). */
  private _record(value: unknown): Readonly<Record<string, unknown>> {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : {};
  }

  private _grants(
    permissions: readonly string[],
    roles: readonly string[],
    groups: readonly string[],
  ): CallerGrants {
    return {
      permissions: [...new Set(permissions)],
      roles: [...new Set(roles)],
      groups: [...new Set(groups)],
    };
  }
}

/** The claims mappers of the known identity providers: `claimsMappers.keycloak({ ownClient: 'orders' })`. */
export const claimsMappers: ClaimsMappers = new ClaimsMappersImpl();
