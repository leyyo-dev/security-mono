import { builtin, DeveloperError, registry, type AnyClass } from '@leyyo/core';
import { securityArea } from './security-area.ts';
import type { FieldOperation } from './field-operation.ts';
import type { PermissionScope } from './permission-evaluation.ts';
import { FQN } from './leyyo/namespace.ts';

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

/**
 * Decides the fields marked with `@Facet`: by data (the grants of a product), not by rules in
 * code. The security provider answers (`facet`); without one, or by default, every facet is
 * closed.
 */
export interface FacetResolution {
  /** Whether the caller may do the operation on the facet. */
  allows(question: FacetQuestion): boolean;
}

class FacetResolutionImpl implements FacetResolution {
  allows(question: FacetQuestion): boolean {
    return securityArea.find()?.facet(question) ?? false;
  }
}

/** How the facets of the process are decided. */
export const facetResolution: FacetResolution = new FacetResolutionImpl();

const facetDef = builtin(FQN.of('Facet'), () =>
  registry.define<string, 'field'>({
    fqn: FQN.of('Facet'),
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
 * (`facet` of the security provider), not by rules in code, and it stays closed until the data opens it.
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
