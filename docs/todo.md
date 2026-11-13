# Todo

## Later

- [1][low] Support `@Authenticate` in `event` calls: the listener of leyyo/broker-mono sets
  `CALL_REQUEST` of `@leyyo/core` from the headers of a message, which the schemes read (`http`,
  `graphql` and `ws` done 2026-11-13; moved from leyyo/caller-mono todo [4], 2026-11-11).
- [2][mid] Give `this:<action>` permissions the project group of the service (moved from
  leyyo/common-mono todo [8] on 2026-11-13; the middleware it named is written here). Permission
  names are `<scope>:<action>` (the user, 2026-11-10): `glo:` for every service, a project group's
  name for the services of that group (`gateway` for `gateway-service` and `gateway-manager`), an
  entity for one entity. In code `this:<action>` stands for the group of the service, so the code
  stays the same in every service of the group, while IAM and the token always hold the full name
  (`gateway:set-immutable`); not `self:`, which usually means the caller's own data.
  - Where a service takes its group from is open (postponed by the user, 2026-11-10): the
    monorepo's project name was proposed, written into the manifest by the build, since a running
    image has no monorepo. Not every team uses a monorepo (the user), so the group must also be
    given another way (package.json, config), the monorepo only a default.
  - Settle the stereotypes of the security decorators with it (an idea, 2026-11-06):
    `check:security` and `enricher:security`, a `policy` kind for `@Policy` classes, an `access`
    kind for the field access decorators.
