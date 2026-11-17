# Todo

## From the notes (user, 2026-11-17)

- [3][low] Make **`@LoadPermissions` an enricher**: it is a check (`defineCheck`,
  `workspaces/base/src/security.ts`) but writes the context; check `@LoadSubject` the same way
  (`~/.claude/notes/leyyo-iam.md`, "Open" 2). Its callback answers a result instead of writing the
  context: `{ permissions, roles, groups, ... }`, `true` or `false`, applied by a replaceable
  `setApply` (the user, 2026-11-17).
- [4][mid] Build the **`security` provider area** decided on 2026-11-11: `SecurityProvider` /
  `SecuritySetup`, one hook method per decorator, a JWT provider a product's provider extends,
  attached with `.security({ defaultSchemes })`; it replaces `setCallback` and the `install()` of
  each package (`~/.claude/notes/leyyo-iam.md`, decision 2).
- [5][low] **Passport** for federated sign-in (strategies by name) and a **claims mapper per
  identity provider** (Keycloak `realm_access` / `resource_access`, Auth0 `permissions` into roles,
  permissions and groups for IAM); layers 3 and 4 of the call-security design
  (`~/.claude/notes/leyyo-iam.md`).
- [6][low] **`@ApiKey` per route**: where the key is read
  (`{ in: 'header' | 'query' | 'cookie', name }`), and the same option feeds the OpenAPI security
  scheme of doc-mono, so it is never passed by hand (`~/.claude/notes/leyyo-iam.md`, the user,
  2026-11-17).
- [7][low] **`basic` only over TLS**: refuse a Basic request that did not come over TLS, judged by
  the trusted `Forwarded` / `X-Forwarded-Proto` of core (TLS ends at the ingress); on a developer
  machine only a warning (the user, 2026-11-17).
- [8][nth] An **`mtls` scheme** (client certificates), when a partner needs it without a service
  mesh; service-to-service trust stays with the mesh and the tokens (the user, 2026-11-17).

## Docs out of date (user, 2026-11-17)

Found while writing `docs/use-cases.md`; the code is right, the docs follow it.

- [9][mid] The first paragraph of `workspaces/base/README.md` is the monorepo's description pasted
  before the package's own, with no break between them.
