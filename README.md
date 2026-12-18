<!-- prettier-ignore-start -->
<!-- banner:start -->
```text
                                                ░██   ░██
                                                      ░██
 ░███████  ░███████  ░███████ ░██    ░██░██░████░██░████████░██    ░██
░██       ░██    ░██░██    ░██░██    ░██░███    ░██   ░██   ░██    ░██
 ░███████ ░█████████░██       ░██    ░██░██     ░██   ░██   ░██    ░██
       ░██░██       ░██    ░██░██   ░███░██     ░██   ░██   ░██   ░███
 ░███████  ░███████  ░███████  ░█████░██░██     ░██    ░████ ░█████░██
                                                                   ░██
                                                             ░███████

░█████████████  ░███████ ░████████  ░███████
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██░██    ░██░██    ░██░██    ░██
░██   ░██   ░██ ░███████ ░██    ░██ ░███████
```
<!-- banner:end -->
<!-- prettier-ignore-end -->

🟩 leyyo
🟩 monorepo

🟦 typescript

🟥 x-monorepo

# @leyyo/security-mono

Security of the Leyyo platform for Node.js: the security area and its providers, authentication schemes and the JWT scheme

Workspaces (each versions on its own):

- `workspaces/base`: `@leyyo/security`, the base package: the decorators, the `security` area,
  `SecurityProvider`, `SecuritySetup` and `PlainSecurityProvider` (`x-be-component`).
- `workspaces/jwt`: `@leyyo/security-jwt`, `JwtSecurityProvider` with the `jwt` scheme
  (`x-be-component`).
- `workspaces/basic`: `@leyyo/security-basic`, the `basic` scheme (`x-be-component`).
- `workspaces/api-key`: `@leyyo/security-api-key`, the `api-key` scheme (`x-be-component`).
- `workspaces/passport`: `@leyyo/security-passport`, federated sign-in with Passport strategies by
  name (`x-be-component`).

`@leyyo/security-entity` (the record rules on the repositories of `@leyyo/entity`) lives in
leyyo/entity-mono since 2026-11-16, under the same name.

The design of the security area is `docs/design.md`; the use cases are `docs/use-cases.md`.

## Commands

- `npm run check`: types, lint, format, unused code (knip) and tests; it must pass before a commit.
- `npm run fix`: formats and fixes what lint can.
- `leyyo commit "<message>"`, `leyyo publish`: the global leyyo CLI (`npm i -g @leyyo/cli-runner`).
- `leyyo generate <kind> <Name>` (`leyyo g`): new files of the leyyo kinds; `leyyo generate help`.
