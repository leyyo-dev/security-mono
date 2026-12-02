import {
  DeveloperError,
  pipeline,
  provider,
  registry,
  type AnyClass,
  type DecoratorRef,
} from '@leyyo/core';
import { carriedSecurity } from './carried-security.ts';
import { SecurityProvider } from './security-provider.ts';

/** The methods of `SecurityProvider` without a default, which a used decorator needs. */
type RequiredHook = 'loadPermissions' | 'loadSubject' | 'recordSubject' | 'verifyBinding';

/**
 * The attached security provider as the decorators and engines of this package read it, and the
 * checks at start that it answers what the registry uses.
 * @internal
 */
export interface SecurityArea {
  /**
   * The attached provider, or `undefined`; in an isolated worker without one, the stand-in that
   * answers from the caller the main thread verified (`CarriedSecurityProvider`).
   */
  find(): SecurityProvider | undefined;
  /**
   * The attached provider.
   * @throws {DeveloperError} `leyyo.security.provider.none` when none is attached.
   */
  get(where: string): SecurityProvider;
  /** Whether the provider overrides a method without a default. */
  answers(value: SecurityProvider, method: RequiredHook): boolean;
  /**
   * The classes that carry the decorator: every class of the registry (at start), or those of
   * `classes` (the classes of a unit loaded after the start, `catalog.onLoaded`).
   */
  classesOf(def: DecoratorRef, classes?: readonly AnyClass[]): readonly AnyClass[];
  /**
   * Checks at start that a decorator in use has a provider that answers its method (a lifecycle
   * extension of the decorator's module calls it); with `classes`, only whether one of them uses it
   * (a unit loaded after the start).
   * @throws {DeveloperError} `leyyo.security.provider.none`, `leyyo.security.provider.missing-hook`.
   */
  requireHook(
    def: DecoratorRef,
    method: RequiredHook,
    decorator: string,
    classes?: readonly AnyClass[],
  ): void;
  /**
   * Checks at start that a decorator in use (on a class, a method or the app's pipeline) has a
   * provider; with `classes`, only whether one of them uses it (a unit loaded after the start).
   * @throws {DeveloperError} `leyyo.security.provider.none`.
   */
  requireProvider(def: DecoratorRef, decorator: string, classes?: readonly AnyClass[]): void;
}

class SecurityAreaImpl implements SecurityArea {
  find(): SecurityProvider | undefined {
    return provider.find(SecurityProvider) ?? carriedSecurity.find();
  }

  get(where: string): SecurityProvider {
    const found = this.find();
    if (found === undefined) {
      throw this._none(where);
    }
    return found;
  }

  answers(value: SecurityProvider, method: RequiredHook): boolean {
    return value[method] !== SecurityProvider.prototype[method];
  }

  classesOf(def: DecoratorRef, classes?: readonly AnyClass[]): readonly AnyClass[] {
    return classes === undefined
      ? registry.classesBy(def)
      : classes.filter((c) => registry.has(c, def));
  }

  requireHook(
    def: DecoratorRef,
    method: RequiredHook,
    decorator: string,
    classes?: readonly AnyClass[],
  ): void {
    const where = this._usedAt(def, classes);
    if (where === undefined) {
      return;
    }
    const found = this.get(where);
    if (!this.answers(found, method)) {
      throw new DeveloperError(
        'leyyo.security.provider.missing-hook',
        `${where} uses @${decorator}, but the security provider ${found.label} does not answer ${method}`,
        {
          where,
          decorator,
          method,
          provider: found.label,
          hint: `@${decorator} has no default answer; the security provider gives it, usually the provider of your IAM.`,
          fix: `Attach a provider that overrides ${method}: extend ${found.constructor.name} (or the provider of your IAM) and override ${method}.`,
        },
      );
    }
  }

  requireProvider(def: DecoratorRef, decorator: string, classes?: readonly AnyClass[]): void {
    const where = this._usedAt(def, classes);
    if (where !== undefined && this.find() === undefined) {
      throw this._none(where, decorator);
    }
  }

  /**
   * The first place the decorator is used: a class, or the app's pipeline; with `classes`, one of
   * them only (the pipeline was checked at start).
   */
  private _usedAt(def: DecoratorRef, classes?: readonly AnyClass[]): string | undefined {
    const [cls] = this.classesOf(def, classes);
    if (cls !== undefined) {
      return cls.name;
    }
    return classes === undefined && pipeline.middleware.some((m) => m.def === def)
      ? 'pipeline'
      : undefined;
  }

  private _none(where: string, decorator?: string): DeveloperError {
    return new DeveloperError(
      'leyyo.security.provider.none',
      `${where} uses security, but no security provider is attached`,
      {
        where,
        ...(decorator === undefined ? {} : { decorator }),
        hint: 'The security decorators ask the provider of the security area: the schemes of @Authenticate, the answers of @LoadPermissions, ...',
        fix: 'Attach one at startup: JwtSecurityProvider.create().jwt({ ... }).attach() of @leyyo/security-jwt, or PlainSecurityProvider.create().security({ schemes: { ... } }).attach().',
      },
    );
  }
}

/**
 * The security area of the process.
 * @internal
 */
export const securityArea: SecurityArea = new SecurityAreaImpl();
