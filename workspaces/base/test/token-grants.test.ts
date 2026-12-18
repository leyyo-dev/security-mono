import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import { AUTH_CLAIMS, Output, type Token } from '@leyyo/core';
import {
  Authenticate,
  claimsMappers,
  HasPermission,
  HasRole,
  LoadPermissions,
  tokenGrants,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('token-grants-test');

const KEYCLOAK = 'https://id.acme.example/realms/acme';
const AUTH0 = 'https://acme.eu.auth0.com/';

/** A scope holding only the claims. */
function scopeOf(claims: Record<string, unknown> | undefined) {
  return {
    find<T>(token: Token<T>): T | undefined {
      return token === (AUTH_CLAIMS as unknown) ? (claims as T | undefined) : undefined;
    },
  };
}

const keycloakToken = {
  iss: KEYCLOAK,
  realm_access: { roles: ['offline_access', 'staff', 'staff'] },
  resource_access: {
    orders: { roles: ['editor'] },
    billing: { roles: ['viewer', 7] },
    account: { roles: ['manage-account'] },
  },
  groups: ['/staff/editors'],
  authorization: {
    permissions: [
      { rsname: 'invoice', scopes: ['read', 'pay'] },
      { rsname: 'report' },
      { scopes: ['nameless'] },
    ],
  },
};

describe('claims mappers', () => {
  test('[security-t266] keycloak: realm and client roles, groups and the permissions of a requesting party token', () => {
    const mapped = claimsMappers.keycloak({ ownClient: 'orders', clients: ['orders', 'billing'] })(
      keycloakToken,
    );
    assert.deepEqual(mapped, {
      permissions: ['invoice:read', 'invoice:pay', 'report'],
      roles: ['offline_access', 'staff', 'editor', 'billing:viewer'],
      groups: ['/staff/editors'],
    });
    // Every client by default, each prefixed.
    assert.deepEqual(claimsMappers.keycloak()(keycloakToken).roles, [
      'offline_access',
      'staff',
      'orders:editor',
      'billing:viewer',
      'account:manage-account',
    ]);
  });

  test('[security-t267] keycloak options: client roles as permissions, no realm roles, no groups', () => {
    const mapped = claimsMappers.keycloak({
      clients: ['orders'],
      clientRolesAs: 'permissions',
      hasRealmRoles: false,
      groupsClaim: '',
    })(keycloakToken);
    assert.deepEqual(mapped, {
      permissions: ['orders:editor', 'invoice:read', 'invoice:pay', 'report'],
      roles: [],
      groups: [],
    });
    // A token without any of the claims, or with claims of other shapes, maps to empty lists.
    assert.deepEqual(
      claimsMappers.keycloak()({ realm_access: 'x', resource_access: [1], authorization: {} }),
      { permissions: [], roles: [], groups: [] },
    );
  });

  test('[security-t268] auth0: the permissions claim as it is, roles and groups from namespaced claims', () => {
    const token = {
      permissions: ['read:orders', 'write:orders'],
      'https://acme.example/roles': ['admin'],
      'https://acme.example/groups': 'ops',
    };
    assert.deepEqual(
      claimsMappers.auth0({
        rolesClaim: 'https://acme.example/roles',
        groupsClaim: 'https://acme.example/groups',
      })(token),
      { permissions: ['read:orders', 'write:orders'], roles: ['admin'], groups: ['ops'] },
    );
    assert.deepEqual(claimsMappers.auth0()(token), {
      permissions: ['read:orders', 'write:orders'],
      roles: [],
      groups: [],
    });
  });

  test('[security-t269] entra: app roles and group ids; a token with too many groups is refused', () => {
    assert.deepEqual(claimsMappers.entra()({ roles: ['Orders.Admin'], groups: ['8f1c'] }), {
      permissions: [],
      roles: ['Orders.Admin'],
      groups: ['8f1c'],
    });
    for (const overage of [
      { _claim_names: { groups: 'src1' }, _claim_sources: {} },
      { hasgroups: true },
    ]) {
      assert.throws(
        () => claimsMappers.entra()({ iss: 'https://sts', ...overage }),
        testMatch.error({ code: 'leyyo.security.claims.groups-overage' }),
      );
    }
  });

  test('[security-t270] paths: a claim name whole first, then as a dotted path; several names join', () => {
    const mapper = claimsMappers.paths({
      permissions: ['https://acme.example/perms', 'extra.perms'],
      roles: 'realm.roles',
      groups: 'missing.path',
    });
    assert.deepEqual(
      mapper({
        'https://acme.example/perms': ['a'],
        extra: { perms: ['b', 'a', ''] },
        realm: { roles: 'r1' },
      }),
      { permissions: ['a', 'b'], roles: ['r1'], groups: [] },
    );
  });
});

@Api()
@Authenticate()
@LoadPermissions()
class GrantApi {
  @Get('/edit')
  @HasRole('editor')
  @Output('string')
  edit(): string {
    return 'edited';
  }

  @Get('/pay')
  @HasPermission('invoice:pay')
  @Output('string')
  pay(): string {
    return 'paid';
  }
}

describe('token grants', () => {
  test('[security-t271] the mapper of the issuer reads the grants; loadPermissions hands them over', async () => {
    let isHandedOver = true;
    attachSecurity(
      {
        authenticate: (ctx) => {
          const claims = ctx.raw as Record<string, unknown> | undefined;
          if (claims === undefined) {
            return false;
          }
          ctx.set(AUTH_CLAIMS, claims);
          return true;
        },
        loadPermissions: (ctx) => (isHandedOver ? (tokenGrants.of(ctx) ?? false) : {}),
      },
      {
        claimsMappers: {
          [KEYCLOAK]: claimsMappers.keycloak({ ownClient: 'orders' }),
          [AUTH0]: claimsMappers.auth0(),
        },
      },
    );
    testMatch.like(await invokeHandler(GrantApi, 'edit', keycloakToken), { body: 'edited' });
    testMatch.like(await invokeHandler(GrantApi, 'pay', keycloakToken), { body: 'paid' });
    const auth0 = { iss: AUTH0, permissions: ['invoice:pay'] };
    testMatch.like(await invokeHandler(GrantApi, 'pay', auth0), { body: 'paid' });
    testMatch.like(await invokeHandler(GrantApi, 'edit', auth0), { status: 403 });
    // An issuer without a mapper has no token grants: loadPermissions answers false (403).
    testMatch.like(await invokeHandler(GrantApi, 'edit', { ...keycloakToken, iss: 'https://x' }), {
      status: 403,
    });
    // Not handed over, the grants of the token are never taken.
    isHandedOver = false;
    testMatch.like(await invokeHandler(GrantApi, 'edit', keycloakToken), { status: 403 });

    const grants = tokenGrants.of(scopeOf(keycloakToken));
    assert.equal(grants?.issuer, KEYCLOAK);
    assert.ok(Object.isFrozen(grants) && Object.isFrozen(grants.roles));
    assert.equal(tokenGrants.of(scopeOf(keycloakToken)), grants);
    assert.equal(tokenGrants.of(scopeOf(undefined)), undefined);
    assert.equal(tokenGrants.of(scopeOf({ realm_access: { roles: ['x'] } })), undefined);
    // A renewed token is a new set of claims, read again.
    const renewed = { ...keycloakToken, realm_access: { roles: ['other'] } };
    assert.deepEqual(tokenGrants.of(scopeOf(renewed))?.roles, [
      'other',
      'editor',
      'billing:viewer',
      'account:manage-account',
    ]);
  });

  test('[security-t272] a provider names the mapper of its identity provider by overriding claimsMapper', () => {
    const value = attachSecurity();
    assert.equal(value.claimsMapper(KEYCLOAK), undefined);
    Object.defineProperty(value, 'claimsMapper', {
      value: (issuer: string) => (issuer === KEYCLOAK ? claimsMappers.keycloak() : undefined),
    });
    assert.deepEqual(tokenGrants.of(scopeOf({ ...keycloakToken }))?.groups, ['/staff/editors']);
    attachSecurity();
  });
});
