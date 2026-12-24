import {
  stereotypes,
  type DecoratorDef,
  type DecoratorTarget,
  type MiddlewareDef,
  type MiddlewareKind,
} from '@leyyo/core';

declare module '@leyyo/core' {
  interface StereotypeMap {
    /** A class of rules that decide the actions on a record class (`@Policy`). */
    policy: true;
    /** A field access rule (`@CanView`, `@DenyUpdate`, ...). */
    access: true;
  }
}

// The registry of stereotypes is global, and tests import the package again.
if (!stereotypes.has('policy')) {
  stereotypes.define('policy', {
    description: 'A class of rules that decide the actions on a record class',
    suffix: 'policy',
    overrides: ['service'],
  });
}
if (!stereotypes.has('access')) {
  stereotypes.define('access', {
    description: 'A rule of who may view, set, update or clear a field',
    overrides: ['decorator'],
  });
}

/**
 * Marks a middleware of this package as `check:security`, `enricher:security` or
 * `interceptor:security`, so listings tell the security middleware from the rest.
 * @internal
 */
export function securityMiddleware<O, K extends MiddlewareKind>(
  def: MiddlewareDef<O, K>,
): MiddlewareDef<O, K> {
  stereotypes.$leyyo.mark(def, def.middlewareKind, { sub: 'security' });
  return def;
}

/**
 * Marks a field access decorator as `access`.
 * @internal
 */
export function accessRule<O, K extends DecoratorTarget>(
  def: DecoratorDef<O, K>,
): DecoratorDef<O, K> {
  stereotypes.$leyyo.mark(def, 'access');
  return def;
}
