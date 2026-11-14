import { builtin, DeveloperError, registry, type AnyClass } from '@leyyo/core';
import type { FieldOperation } from './field-operation.ts';
import type { PermissionScope } from './permission-evaluation.ts';

/** What a facet resolver is asked. */
export interface FacetQuestion {
  /** The facet, from `@Facet`: `salary`. */
  readonly facet: string;
  readonly operation: FieldOperation;
  /** The class of the field. */
  readonly cls: AnyClass;
  /** The `@Resource` of the class, if it has one. */
  readonly resource: string | undefined;
  /** The values of the call. */
  readonly scope: PermissionScope;
}

/** Decides by data whether the caller may do the operation on the facet. */
export type FacetResolver = (question: FacetQuestion) => boolean;

/**
 * Decides the fields marked with `@Facet`: by data (the grants of a product), not by rules in
 * code. Without a resolver every facet is closed.
 */
export interface FacetResolution {
  /** Whether a resolver is set. */
  readonly hasResolver: boolean;
  /** Whether the caller may do the operation on the facet; `false` without a resolver. */
  allows(question: FacetQuestion): boolean;
  /**
   * Sets the resolver, once at startup.
   * @throws {DeveloperError} `leyyo.security.facet.resolver-set` when one is set.
   */
  use(resolver: FacetResolver): void;
  /** Removes the resolver. Only for tests. */
  $testReset(): void;
}

class FacetResolutionImpl implements FacetResolution {
  private _resolver: FacetResolver | undefined;

  get hasResolver(): boolean {
    return this._resolver !== undefined;
  }

  allows(question: FacetQuestion): boolean {
    return this._resolver?.(question) ?? false;
  }

  use(resolver: FacetResolver): void {
    if (this._resolver !== undefined) {
      throw new DeveloperError(
        'leyyo.security.facet.resolver-set',
        'The facet resolver is set already',
        {
          hint: 'One resolver decides every facet of the process, so the fields never disagree.',
          fix: 'Keep one facetResolution.use(...), in the startup code or in one security package.',
        },
      );
    }
    this._resolver = resolver;
  }

  $testReset(): void {
    this._resolver = undefined;
  }
}

/** How the facets of the process are decided. */
export const facetResolution: FacetResolution = new FacetResolutionImpl();

const facetDef = builtin('leyyo.security.Facet', () =>
  registry.define<string>({
    fqn: 'leyyo.security.Facet',
    targets: ['field'],
    inherit: 'inherit',
    category: 'field',
    tags: ['security'],
    validate: (name) => {
      if (name.trim() === '') {
        throw new DeveloperError('leyyo.security.facet.no-name', '@Facet needs a name', {
          hint: 'The data that opens the field names it by its facet; an empty name opens nothing.',
          fix: "Name the facet: @Facet('salary').",
        });
      }
    },
  }),
);

/**
 * Marks a field as a facet: who may view, set, update or clear it is decided by data
 * (`facetResolution`), not by rules in code, and it stays closed until the data opens it.
 */
export const Facet = facetDef.factory((name: string) => facetDef.decorate(name));

/**
 * The facets of the fields of a class, by field name.
 * @internal
 */
export function facetsOf(cls: AnyClass): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const entry of registry.decoratorsOf(cls, { def: facetDef })) {
    if (entry.member !== undefined) {
      out.set(entry.member, entry.options as string);
    }
  }
  return out;
}
