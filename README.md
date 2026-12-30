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

_Authentication, access policies, and field-level security rules._

🟩 leyyo
🟩 monorepo

🟦 typescript

🟥 x-monorepo

# @leyyo/security-mono

Security of the Leyyo platform for Node.js: the security area and its providers, authentication schemes and the JWT scheme

Workspaces (each versions on its own):

| Workspace                                                                            | Package                                                                              | What it is                                                                                                                                 |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| [base](https://github.com/leyyo-dev/security-mono/tree/main/workspaces/base)         | [`@leyyo/security`](https://www.npmjs.com/package/@leyyo/security)                   | the base package: the decorators, the `security` area, `SecurityProvider`, `SecuritySetup` and `PlainSecurityProvider` (`x-be-component`). |
| [jwt](https://github.com/leyyo-dev/security-mono/tree/main/workspaces/jwt)           | [`@leyyo/security-jwt`](https://www.npmjs.com/package/@leyyo/security-jwt)           | `JwtSecurityProvider` with the `jwt` scheme (`x-be-component`).                                                                            |
| [basic](https://github.com/leyyo-dev/security-mono/tree/main/workspaces/basic)       | [`@leyyo/security-basic`](https://www.npmjs.com/package/@leyyo/security-basic)       | the `basic` scheme (`x-be-component`).                                                                                                     |
| [api-key](https://github.com/leyyo-dev/security-mono/tree/main/workspaces/api-key)   | [`@leyyo/security-api-key`](https://www.npmjs.com/package/@leyyo/security-api-key)   | the `api-key` scheme (`x-be-component`).                                                                                                   |
| [audit](https://github.com/leyyo-dev/security-mono/tree/main/workspaces/audit)       | [`@leyyo/security-audit`](https://www.npmjs.com/package/@leyyo/security-audit)       | the audit events: who did what to which record, handed over one way (`x-be-component`).                                                    |
| [passport](https://github.com/leyyo-dev/security-mono/tree/main/workspaces/passport) | [`@leyyo/security-passport`](https://www.npmjs.com/package/@leyyo/security-passport) | federated sign-in with Passport strategies by name (`x-be-component`).                                                                     |

`@leyyo/security-entity` (the record rules on the repositories of `@leyyo/entity`) lives in
leyyo/entity-mono since 2026-11-16, under the same name.

The design of the security area is `docs/design.md`; the use cases are `docs/use-cases.md`.

## Commands

- `npm run check`: types, lint, format, unused code (knip) and tests; it must pass before a commit.
- `npm run fix`: formats and fixes what lint can.
- `leyyo commit "<message>"`, `leyyo publish`: the global leyyo CLI (`npm i -g @leyyo/cli-runner`).
- `leyyo generate <kind> <Name>` (`leyyo g`): new files of the leyyo kinds; `leyyo generate help`.
