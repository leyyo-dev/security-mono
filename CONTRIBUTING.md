# Contributing

A Leyyo monorepo (the leyyo `mon` rules). Its packages live in `workspaces/<folder>` and share one
version; the root `workspaces` field lists them in build order. The developer tools (bump, commit,
publish, banner, generate) come from the global leyyo CLI (`npm i -g @leyyo/cli-runner`); nothing
a CI runs needs it.

## Dependencies

- `@leyyo/core` comes from the registry; it is a peer dependency of every package, and a dev
  dependency for its own tests.
- Inside this repository packages resolve to their source through the `@leyyo/security-mono`
  condition (tsconfig `customConditions`, Vitest `resolve.conditions`), in builds to `dist/`.
  Every Leyyo monorepo has its own condition, so packages of another one resolve to their `dist/`.
- No package here depends on `@leyyo/entity`: `@leyyo/security-entity`, which applies the record
  rules to its repositories, moved to leyyo/entity-mono on 2026-11-16 under the same name, since
  `@leyyo/entity-http` uses `@leyyo/security` and the two repositories depended on each other.
- `@leyyo/security-jwt` fetches the key set with `HttpClient` of `@leyyo/http` (a peer and dev
  dependency, never `fetch`; decided by the user 2026-11-16, breaking). The application attaches
  the `http-client` provider; without one the `DeveloperError` `leyyo.core.provider.missing` of
  `HttpClient` passes through `RemoteKeySet` as it is (never counted as a failed fetch, never a
  503). The client sends no token, correlation id or baggage (the identity provider is a third
  party); a status of 400 or more (an `HttpError` of the client) and a 2xx or 3xx other than 200
  are both `KeySetUnavailableError` with `reason: 'jwks-status'`. The tests attach `FetchProvider`
  of `@leyyo/http-fetch` (a dev dependency).
- The JWT tests take `@leyyo/queue` (2.0.59 or later, a dev dependency of `@leyyo/security-jwt`)
  for its memory driver: a queue job's headers are its caller's request, so `@Authenticate` on a
  worker is tested with real jobs.

## Code

English, JSDoc on every export, `.ts` extensions in relative imports, `import type`, full
strictness, no `any`, standard TC39 decorators, `@leyyo/core` imported first. FQNs come from each
package's `src/leyyo/namespace.ts` (`FQN.of('X')`, prefix `leyyo.security`), made with `leyyo g fqn leyyo.security -w base`.

Stereotypes (`src/stereotypes.ts` of `base`): every middleware is wrapped in
`securityMiddleware(...)` (`check:security`, `enricher:security`, `interceptor:security`), every
field access decorator in `accessRule(...)` (`access`); `@Policy` gives its class the `policy`
stereotype.

Start checks (the lifecycle extensions of `base`: `@Authenticate` in the chain, `@LoadPermissions`
for the grant rules, the ACR levels, the schemes, the provider hooks, the gates, the record reads,
`@Authorize` on reads) run at start over the registry and again, through `catalog.onLoaded` of
`@leyyo/core`, over the classes of every unit loaded after the start (a lazy controller, listener,
worker, job): a class that fails one fails its load with the check's own key and never serves.
A new start check takes the classes (`securityArea.classesOf(def, classes)`) and does the same.

## Tests

- Vitest; tests live in each package's `test/` folder as `*.test.ts`, named by their id
  (`[security-t12] ...`, numbers from `commands/next-id.cjs` of leyyo/common-mono).
- `describe`/`test` are imported from `vitest` (never `it`); assertions use `node:assert`
  (`import { strict as assert } from 'node:assert'`), and `testMatch` of `@leyyo/core/testing`
  where it has no form (`same`, `like`, `error`, `anyOf`, `text`, `someOf`). Never Vitest's
  `expect`; ESLint asks for `test` and for an assertion in every test.
- Test runs are quiet: test workers write nothing to stdout (`vitest.setup.ts`).
- The shared test helpers come from the registry: `guardSuite` of `@leyyo/test/vitest` is the
  `guard.test.ts` of every driver, `vitestKit.useHttpServer` the key set server of the JWT tests;
  `testTool` of `@leyyo/core/testing` gives the error and rejection readers and `settle(ms)`.

## Before committing

`npm run check` must pass. Packages version on their own: every commit raises the version of each
package it changes and leaves the others as they are. Stage the files (`git add`), then
`leyyo commit "<message>"` raises the build number of the changed packages when needed
(`leyyo bump minor -w <workspace>` and the like for a bigger step). The pre-commit hook
(`leyyo guard`) refuses a commit that leaves a changed package at its version in `HEAD` or moves the
version of a package that did not change.
