import {
  AUTH_CLAIMS,
  builtin,
  defineCheck,
  DeveloperError,
  registry,
  type HandlerContext,
} from '@leyyo/core';
import { securityMiddleware } from './stereotypes.ts';
import { Authenticate, FORBIDDEN, SECURED_CONTEXTS } from './security.ts';
import { ClaimRequiredError } from './errors/claim-required.error.ts';
import { ClaimDeniedError } from './errors/claim-denied.error.ts';

/** A claim and the values a rule names; `values` is empty for `@RequireClaim`. */
interface ClaimRule {
  readonly name: string;
  readonly values: readonly unknown[];
}

/** A claim and a test of its value. */
interface ClaimTest {
  readonly name: string;
  readonly test: (value: unknown) => boolean;
}

/** Only `true` passes a claim test; a promise is a developer error (it would read as a pass). */
function passesTest(rule: ClaimTest, value: unknown): boolean {
  const answer: unknown = rule.test(value);
  if (typeof (answer as { then?: unknown } | null)?.then === 'function') {
    (answer as Promise<unknown>).then(
      () => undefined,
      () => undefined,
    );
    throw asyncTest(rule.name);
  }
  return answer === true;
}

function asyncTest(claim: string): DeveloperError {
  return new DeveloperError(
    'leyyo.security.claim.async-test',
    `The test of the claim ${claim} is async`,
    {
      claim,
      hint: 'A claim test reads the verified claims of the call and answers at once; a promise is not true.',
      fix: `Make the test of @CheckClaim('${claim}', ...) return a boolean; load what it needs before (an enricher or @LoadPermissions).`,
    },
  );
}

function noName(decorator: string): DeveloperError {
  return new DeveloperError('leyyo.security.claim.no-name', `@${decorator} needs a claim name`, {
    decorator,
    hint: 'The rule reads one claim of the verified credential; an empty name reads nothing.',
    fix: `Name the claim: @${decorator}('tier', 'gold'), dotted for a nested one ('address.country').`,
  });
}

function checkRule(decorator: string, isValueRequired: boolean) {
  return (rule: ClaimRule): void => {
    if (rule.name.trim() === '') {
      throw noName(decorator);
    }
    if (isValueRequired && rule.values.length === 0) {
      throw new DeveloperError(
        'leyyo.security.claim.no-values',
        `@${decorator} needs at least one value`,
        {
          decorator,
          claim: rule.name,
          hint: 'The rule compares the claim with the values it lists; with none it would refuse or allow everyone.',
          fix: `List the values: @${decorator}('${rule.name}', 'first', 'second'), or use @RequireClaim('${rule.name}') to need only the claim.`,
        },
      );
    }
  };
}

const skipClaimDef = builtin('leyyo.security.SkipClaim', () =>
  registry.define<string, 'method'>({
    fqn: 'leyyo.security.SkipClaim',
    targets: ['method'],
    repeat: 'multiple',
    tags: ['security'],
    validate: (name) => {
      if (name.trim() === '') {
        throw noName('SkipClaim');
      }
    },
  }),
);

/**
 * Cancels the claim rules of the class (and the app) for one claim on this method:
 * `@SkipClaim('tier')`.
 */
export const SkipClaim = skipClaimDef.factory((name: string) => skipClaimDef.decorate(name));

/** Reads a claim of the call, dotted for a nested one; `undefined` when it is missing. */
function claimOf(ctx: HandlerContext, name: string): unknown {
  let value: unknown = ctx.find(AUTH_CLAIMS);
  for (const part of name.split('.')) {
    if (typeof value !== 'object' || value === null) {
      return undefined;
    }
    value = (value as Readonly<Record<string, unknown>>)[part];
  }
  return value;
}

/** Whether the method skips the claim. */
function isSkipped(ctx: HandlerContext, name: string): boolean {
  return registry
    .decoratorsOf(ctx.host, { def: skipClaimDef, member: ctx.member })
    .some((e) => e.options === name);
}

/** Whether the claim (each element of a list) is one of the values, compared strictly. */
function matches(claim: unknown, values: readonly unknown[]): boolean {
  const items = Array.isArray(claim) ? (claim as readonly unknown[]) : [claim];
  return items.some((item) => values.some((value) => item === value));
}

function claimCheck<O>(
  name: string,
  validate: (options: O) => void,
  decide: (ctx: HandlerContext, options: O) => boolean,
) {
  return builtin(`leyyo.security.${name}`, () =>
    securityMiddleware(
      defineCheck<O>({
        fqn: `leyyo.security.${name}`,
        contexts: SECURED_CONTEXTS,
        tags: ['security'],
        repeat: 'multiple',
        after: [Authenticate],
        failure: FORBIDDEN,
        validate,
        callback: decide,
      }),
    ),
  );
}

const allowClaimDef = claimCheck<ClaimRule>(
  'AllowClaim',
  checkRule('AllowClaim', true),
  (ctx, rule) => {
    if (isSkipped(ctx, rule.name) || matches(claimOf(ctx, rule.name), rule.values)) {
      return true;
    }
    throw new ClaimRequiredError({ claim: rule.name });
  },
);
/**
 * The claim must be one of the values (any element of a list claim); a missing claim fails.
 * Values are OR-ed, stacked decorators AND-ed. 403 (`ClaimRequiredError`) otherwise.
 */
export const AllowClaim = allowClaimDef.factory((name: string, ...values: unknown[]) =>
  allowClaimDef.decorate({ name, values }),
);

const denyClaimDef = claimCheck<ClaimRule>(
  'DenyClaim',
  checkRule('DenyClaim', true),
  (ctx, rule) => {
    if (isSkipped(ctx, rule.name) || !matches(claimOf(ctx, rule.name), rule.values)) {
      return true;
    }
    throw new ClaimDeniedError({ claim: rule.name });
  },
);
/** The claim must be none of the values; a missing claim passes. 403 (`ClaimDeniedError`) otherwise. */
export const DenyClaim = denyClaimDef.factory((name: string, ...values: unknown[]) =>
  denyClaimDef.decorate({ name, values }),
);

const requireClaimDef = claimCheck<ClaimRule>(
  'RequireClaim',
  checkRule('RequireClaim', false),
  (ctx, rule) => {
    if (isSkipped(ctx, rule.name) || claimOf(ctx, rule.name) !== undefined) {
      return true;
    }
    throw new ClaimRequiredError({ claim: rule.name });
  },
);
/** The claim must be present, whatever its value. 403 (`ClaimRequiredError`) otherwise. */
export const RequireClaim = requireClaimDef.factory((name: string) =>
  requireClaimDef.decorate({ name, values: [] }),
);

const checkClaimDef = claimCheck<ClaimTest>(
  'CheckClaim',
  (rule) => {
    if (rule.name.trim() === '') {
      throw noName('CheckClaim');
    }
    if (rule.test.constructor.name === 'AsyncFunction') {
      throw asyncTest(rule.name);
    }
  },
  (ctx, rule) => {
    const value = claimOf(ctx, rule.name);
    if (isSkipped(ctx, rule.name) || (value !== undefined && passesTest(rule, value))) {
      return true;
    }
    throw new ClaimRequiredError({ claim: rule.name });
  },
);
/**
 * The claim must pass the test: `@CheckClaim('age', (v) => typeof v === 'number' && v >= 18)`;
 * a missing claim fails, and only `true` passes. 403 (`ClaimRequiredError`) otherwise; an `async`
 * test is a developer error (`leyyo.security.claim.async-test`).
 */
export const CheckClaim = checkClaimDef.factory((name: string, test: (value: unknown) => boolean) =>
  checkClaimDef.decorate({ name, test }),
);
