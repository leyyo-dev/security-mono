import { config } from '@leyyo/core';
import { entitySchema, queryFilters } from '@leyyo/entity';
import { RecordAccessConfig, recordAccess } from '@leyyo/security';

/** Applies the record rules of `@leyyo/security` to the repositories of `@leyyo/entity`. */
export interface SecurityEntity {
  /**
   * Sets the query filter of the repositories, once at startup: in a call with `@AuthorizeQuery`
   * lists and reports read only the records the caller may act on (conditions of the query, so
   * paging stays right); with `@AuthorizeRecord` reads by id or key find only those, and the
   * writes of the call (`update`, `replace`, `upsert`, `setInternal`, `trash`, `recover`,
   * `remove`) find only those and store only such records (`insert`, `update`). It also gives
   * `entitySchema` the four token lists of the record ACL (`RecordAccessConfig`: `allowTokens`,
   * `denyTokens`, `inheritLineage`, `lineage`), so `entity.schema` makes a list index per list on
   * every record collection and the conditions of `recordAccess` use them. Call it after the
   * config is loaded, so a path set in `SECURITY_RECORD_*` is the one indexed.
   * @throws {DeveloperError} `leyyo.entity.query-filter-set` when another filter is set,
   * `leyyo.security.record.applier-set` when installed twice,
   * `leyyo.entity.store.invalid-path` for a configured path that is not a record path.
   */
  install(): void;
}

/** The owner of the list paths in `entitySchema`. */
const OWNER = '@leyyo/security-entity';

class SecurityEntityImpl implements SecurityEntity {
  install(): void {
    recordAccess.useApplier(OWNER);
    const paths = config.isLoaded ? config.get(RecordAccessConfig) : new RecordAccessConfig();
    entitySchema.useListPaths(OWNER, [
      paths.allowTokens,
      paths.denyTokens,
      paths.inheritLineage,
      paths.lineage,
    ]);
    queryFilters.use(async ({ cls, use }) => {
      // Lists and reports by `@AuthorizeQuery`; reads by id and writes by `@AuthorizeRecord`.
      const action = recordAccess.actionOf(use === 'list' || use === 'report' ? 'query' : 'record');
      return action === undefined ? undefined : await recordAccess.conditions(action, cls);
    });
  }
}

/** The bridge between the record rules and the repositories. */
export const securityEntity: SecurityEntity = new SecurityEntityImpl();
