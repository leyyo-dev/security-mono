import { afterAll, beforeAll, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import {
  asl,
  AUTH_CLAIMS,
  CALL_REQUEST,
  HandlerContext,
  PERMISSIONS,
  provider,
  registry,
  ROLES,
} from '@leyyo/core';
import { Authenticate, claimsMappers, tokenGrants, type IssuerGrants } from '@leyyo/security';
import { jose, JwtSecurityProvider } from '@leyyo/security-jwt';
import { vitestKit } from '@leyyo/test/vitest';
import { FetchProvider } from '@leyyo/http-fetch';

class Probe {
  probe(): void {
    // The handler a test call stands for.
  }
}

const KEYCLOAK = 'http://127.0.0.1/realms/acme';
const AUTH0 = 'https://acme.eu.auth0.com/';
const AUD = 'orders';

let privateKey: CryptoKey;
let jwk: jose.JWK;
const server = vitestKit.useHttpServer(() => ({ body: { keys: [jwk] } }));

beforeAll(async () => {
  FetchProvider.create().attach();
  const pair = await jose.generateKeyPair('RS256');
  privateKey = pair.privateKey;
  jwk = { ...(await jose.exportJWK(pair.publicKey)), kid: 'kc1', alg: 'RS256' };
});

afterAll(() => {
  provider.$testClear('http-client');
  provider.$testClear('security');
  JwtSecurityProvider.create().attach();
});

/** A token signed like an identity provider signs it (RS256, `kid` of its key set). */
function sign(claims: jose.JWTPayload): Promise<string> {
  return new jose.SignJWT({ aud: AUD, sub: 'u1', ...claims })
    .setProtectedHeader({ alg: 'RS256', kid: 'kc1', typ: 'at+jwt' })
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(privateKey);
}

/** `@Authenticate` with the token; the grants of its issuer and the lists of the call. */
function authenticate(token: string): Promise<{
  grants: IssuerGrants | undefined;
  hasClaims: boolean;
  isWritten: boolean;
}> {
  return asl.run('http', async () => {
    const ctx = new HandlerContext({
      context: 'http',
      host: Probe,
      member: 'probe',
      raw: undefined,
    });
    ctx.setLocal(CALL_REQUEST, { query: {}, headers: { authorization: `Bearer ${token}` } });
    await registry.get(Authenticate).invoke(ctx, undefined);
    return {
      grants: tokenGrants.of(ctx),
      hasClaims: ctx.find(AUTH_CLAIMS) !== undefined,
      isWritten: ctx.find(PERMISSIONS) !== undefined || ctx.find(ROLES) !== undefined,
    };
  });
}

describe('claims mappers on verified tokens', () => {
  test('[security-t273] a Keycloak and an Auth0 token of one service, each read by the mapper of its issuer', async () => {
    provider.$testClear('security');
    JwtSecurityProvider.create()
      .jwt({ issuers: [KEYCLOAK, AUTH0], audiences: [AUD], jwksUrl: `${server().url}/certs` })
      .security({
        claimsMappers: {
          [KEYCLOAK]: claimsMappers.keycloak({ ownClient: AUD }),
          [AUTH0]: claimsMappers.auth0(),
        },
      })
      .attach();
    const keycloak = await authenticate(
      await sign({
        iss: KEYCLOAK,
        azp: AUD,
        realm_access: { roles: ['staff'] },
        resource_access: { [AUD]: { roles: ['editor'] }, billing: { roles: ['viewer'] } },
        groups: ['/staff'],
      }),
    );
    assert.deepEqual(keycloak.grants, {
      issuer: KEYCLOAK,
      permissions: [],
      roles: ['staff', 'editor', 'billing:viewer'],
      groups: ['/staff'],
    });
    // The token is not the IAM: nothing is written to the lists by the mapping.
    assert.equal(keycloak.isWritten, false);
    const auth0 = await authenticate(await sign({ iss: AUTH0, permissions: ['read:orders'] }));
    assert.deepEqual(auth0.grants?.permissions, ['read:orders']);
    // A token of an issuer that is accepted but has no mapper carries no token grants.
    provider.$testClear('security');
    JwtSecurityProvider.create()
      .jwt({ issuers: [KEYCLOAK], audiences: [AUD], jwksUrl: `${server().url}/certs` })
      .attach();
    const plain = await authenticate(
      await sign({ iss: KEYCLOAK, realm_access: { roles: ['staff'] } }),
    );
    assert.equal(plain.hasClaims, true);
    assert.equal(plain.grants, undefined);
  });
});
