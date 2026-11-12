import { queryFilters } from '@leyyo/entity';
import { recordAccess } from '@leyyo/security';

/** Applies the record rules of `@leyyo/security` to the repositories of `@leyyo/entity`. */
export interface SecurityEntity {
  /**
   * Sets the query filter of the repositories, once at startup: in a call with `@AuthorizeQuery`
   * lists and reports read only the records the caller may act on (conditions of the query, so
   * paging stays right); with `@AuthorizeRecord` reads by id or key find only those.
   * @throws {DeveloperError} `leyyo.entity.query-filter-set` when another filter is set,
   * `leyyo.security.record.applier-set` when installed twice.
   */
  install(): void;
}

class SecurityEntityImpl implements SecurityEntity {
  install(): void {
    recordAccess.useApplier('@leyyo/security-entity');
    queryFilters.use(async ({ cls, use }) => {
      const action = recordAccess.actionOf(use === 'read' ? 'record' : 'query');
      return action === undefined ? undefined : await recordAccess.conditions(action, cls);
    });
  }
}

/** The bridge between the record rules and the repositories. */
export const securityEntity: SecurityEntity = new SecurityEntityImpl();
