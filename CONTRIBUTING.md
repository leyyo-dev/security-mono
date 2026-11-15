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

## Code

English, JSDoc on every export, `.ts` extensions in relative imports, `import type`, full
strictness, no `any`, standard TC39 decorators, `@leyyo/core` imported first. FQNs come from each
package's `src/fqn.ts` (`FQN.of('X')`, prefix `leyyo.security`), made with `leyyo g fqn leyyo.security -w base`.

Stereotypes (`src/stereotypes.ts` of `base`): every middleware is wrapped in
`securityMiddleware(...)` (`check:security`, `enricher:security`, `interceptor:security`), every
field access decorator in `accessRule(...)` (`access`); `@Policy` gives its class the `policy`
stereotype.

## Tests

- Vitest; tests live in each package's `test/` folder as `*.test.ts`, with hierarchical ids
  (`[1.1.2] ...`).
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
