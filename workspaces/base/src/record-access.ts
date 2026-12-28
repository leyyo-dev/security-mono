import {
  asl,
  builtin,
  catalog,
  config,
  defineCheck,
  DeveloperError,
  lifecycleExtensions,
  pipeline,
  testResets,
  token,
  type AnyClass,
  type HandlerContext,
} from '@leyyo/core';
import { securityMiddleware } from './stereotypes.ts';
import { RecordAccessConfig } from './config/record-access.config.ts';
import { recordMarking, type RecordMarkers } from './record-markers.ts';
import { Authenticate, FORBIDDEN, LoadPermissions, SECURED_CONTEXTS } from './security.ts';
import { securityArea } from './security-area.ts';
import { FQN } from './leyyo/namespace.ts';

/** The operators the record conditions use; a subset of the filter operators of the stores. */
export type RecordConditionOp =
  'eq' | 'in' | 'undefined' | 'empty-array' | 'intersects' | 'not-intersects';

/** A condition on a field of the record (dotted path), as the stores of `@leyyo/entity` take it. */
export interface RecordFieldCondition {
  readonly path: string;
  readonly op: RecordConditionOp;
  readonly values?: readonly string[];
}

/** Branches joined with OR, each a list of conditions joined with AND (two branches or more). */
export interface RecordOrCondition {
  readonly or: readonly (readonly RecordCondition[])[];
}

/** A condition the records of a read must match. */
export type RecordCondition = RecordFieldCondition | RecordOrCondition;

/**
 * The caller as the record rules see it for one action on one record class: given by the product
 * (from the IAM snapshot of the user), never by the record.
 */
export interface RecordSubject {
  /** The user, who reads every record they own (`@Owner`), denied or not. */
  readonly user?: string;
  /** The ACL tokens of the caller for the action (`<role>~<actor>`): overlap with allow and deny. */
  readonly tokens?: readonly string[];
  /** The parent records whose allow lets the caller act (through `inheritLineage`). */
  readonly allowParents?: readonly string[];
  /** The parent records whose deny stops the caller (through the whole `lineage`). */
  readonly denyParents?: readonly string[];
  /** The classifications the caller may see (`@Classification`); every one when left out. */
  readonly classifications?: readonly string[];
  /**
   * The terms of the caller's boundaries, joined with OR; a term holds the ids of each model,
   * joined with AND (`[{ location: ['bo.kadikoy'], customer: ['bo.x'] }]`). Unrestricted when left
   * out; a model the record class has no `@Boundary` of does not restrict it.
   */
  readonly boundaries?: readonly Readonly<Record<string, readonly string[]>>[];
}

/** What `recordSubject` of the security provider is asked: the action, the record class and its markers. */
export interface RecordQuestion {
  readonly action: string;
  readonly cls: AnyClass;
  readonly markers: RecordMarkers;
}

/** How a call reads records: lists and reports (`query`), or reads of one record (`record`). */
export type RecordRead = 'query' | 'record';

/**
 * The conditions of the records a caller may act on (Model B: the record ACL only narrows):
 * the owner, or (allow empty, overlapping the caller or inherited from an allowing parent) and
 * no overlap with deny or a denying parent; and the classification and the boundaries.
 */
export interface RecordAccess {
  /**
   * Marks that a package applies the conditions to the reads (`@leyyo/security-entity`), once; at
   * start an `@AuthorizeQuery` or `@AuthorizeRecord` without it fails, so a filter is never
   * silently missing.
   * @throws {DeveloperError} `leyyo.security.record.applier-set` when one is set.
   */
  useApplier(name: string): void;
  /** The action of the active call for this kind of read (`@AuthorizeQuery`, `@AuthorizeRecord`). */
  actionOf(read: RecordRead): string | undefined;
  /**
   * The conditions the records of the class must match for the action in the active call:
   * `undefined` when no rule applies (a subject of `'all'`), `'none'` when the caller may act on
   * no record. The subject source is asked for every class, and the record ACL (`allowTokens`,
   * `denyTokens`, the lineage) applies to every class; only the owner, the classification and the
   * boundaries need their markers.
   * @throws {DeveloperError} `leyyo.security.provider.none`, `leyyo.security.provider.missing-hook`
   * when no provider answers `recordSubject`.
   */
  conditions(
    action: string,
    cls: AnyClass,
  ): Promise<readonly RecordCondition[] | 'none' | undefined>;
  /**
   * Checks at start that the `@AuthorizeQuery` and `@AuthorizeRecord` of the registry have a
   * provider that answers `recordSubject` and an applier (a lifecycle extension calls it); with
   * `classes`, those of the classes only (a unit loaded after the start, `catalog.onLoaded`).
   * @throws {DeveloperError} `leyyo.security.provider.none`,
   * `leyyo.security.provider.missing-hook`, `leyyo.security.record.no-applier`.
   */
  verify(classes?: readonly AnyClass[]): void;
  /** Forgets the applier. Only for tests. */
  $testReset(): void;
}

const QUERY_ACTION = token<string>(FQN.of('QueryAction'));
const RECORD_ACTION = token<string>(FQN.of('RecordAction'));

/** The branches as one part: none matches nothing, one is its own conditions, more an OR. */
function anyOf(branches: readonly (readonly RecordCondition[])[]): RecordCondition[] | 'none' {
  if (branches.length === 0) {
    return 'none';
  }
  return branches.length === 1 ? [...(branches[0] ?? [])] : [{ or: branches }];
}

class RecordAccessImpl implements RecordAccess {
  private _applier: string | undefined;

  constructor() {
    testResets.register('leyyo.security.record-access', () => {
      this.$testReset();
    });
  }

  useApplier(name: string): void {
    if (this._applier !== undefined) {
      throw new DeveloperError(
        'leyyo.security.record.applier-set',
        'recordAccess.useApplier is set already',
        {
          applier: this._applier,
          hint: 'One source decides it for the whole process, so lists and reads never disagree.',
          fix: 'Keep one recordAccess.useApplier(...), in the startup code or in one package.',
        },
      );
    }
    this._applier = name;
  }

  actionOf(read: RecordRead): string | undefined {
    return asl.find(read === 'query' ? QUERY_ACTION : RECORD_ACTION);
  }

  async conditions(
    action: string,
    cls: AnyClass,
  ): Promise<readonly RecordCondition[] | 'none' | undefined> {
    const markers = recordMarking.of(cls);
    const subject = await securityArea.get(cls.name).recordSubject({ action, cls, markers });
    if (subject === 'all' || subject === 'none') {
      return subject === 'all' ? undefined : 'none';
    }
    const where: RecordCondition[] = [];
    for (const part of [
      this._acl(subject, markers),
      this._classification(subject, markers),
      this._boundaries(subject, markers),
    ]) {
      if (part === 'none') {
        return 'none';
      }
      where.push(...part);
    }
    return where;
  }

  verify(classes?: readonly AnyClass[]): void {
    for (const def of [authorizeQueryDef, authorizeRecordDef]) {
      // On a class, or for the whole app (`pipeline.use(...)`): both name an action to filter by.
      const [cls] = securityArea.classesOf(def, classes);
      const isAppWide = classes === undefined && pipeline.middleware.some((m) => m.def === def);
      if (cls === undefined && !isAppWide) {
        continue;
      }
      const where = cls?.name ?? 'the app pipeline';
      securityArea.requireHook(def, 'recordSubject', def.fqn.split('.').pop() ?? def.fqn, classes);
      if (this._applier === undefined) {
        throw new DeveloperError(
          'leyyo.security.record.no-applier',
          `${where} authorizes reads of records, but nothing applies the conditions`,
          {
            where,
            hint: '@AuthorizeQuery and @AuthorizeRecord only name the action; the package of the store adds the conditions to its reads. Without it every record would be read.',
            fix: 'Install the package of your store at startup: securityEntity.install() of @leyyo/security-entity.',
          },
        );
      }
    }
  }

  $testReset(): void {
    this._applier = undefined;
  }

  /** The record ACL: the owner, or open (allow empty, overlapping, inherited) and not denied. */
  private _acl(subject: RecordSubject, markers: RecordMarkers): RecordCondition[] | 'none' {
    const paths = config.isLoaded ? config.get(RecordAccessConfig) : new RecordAccessConfig();
    const tokens = subject.tokens ?? [];
    const allowParents = subject.allowParents ?? [];
    const denyParents = subject.denyParents ?? [];
    const open: RecordCondition[][] = [
      [{ path: paths.allowTokens, op: 'undefined' }],
      [{ path: paths.allowTokens, op: 'empty-array' }],
    ];
    if (tokens.length > 0) {
      open.push([{ path: paths.allowTokens, op: 'intersects', values: tokens }]);
    }
    if (allowParents.length > 0) {
      open.push([{ path: paths.inheritLineage, op: 'intersects', values: allowParents }]);
    }
    const granted: RecordCondition[] = [{ or: open }];
    if (tokens.length > 0) {
      granted.push(this._notIn(paths.denyTokens, tokens));
    }
    if (denyParents.length > 0) {
      granted.push(this._notIn(paths.lineage, denyParents));
    }
    if (markers.owner === undefined || subject.user === undefined) {
      return granted;
    }
    return anyOf([[{ path: markers.owner, op: 'eq', values: [subject.user] }], granted]);
  }

  /** No overlap with the list, also when the record has none (`not-` is false for a missing field). */
  private _notIn(path: string, values: readonly string[]): RecordCondition {
    return {
      or: [[{ path, op: 'undefined' }], [{ path, op: 'not-intersects', values }]],
    };
  }

  private _classification(
    subject: RecordSubject,
    markers: RecordMarkers,
  ): RecordCondition[] | 'none' {
    if (markers.classification === undefined || subject.classifications === undefined) {
      return [];
    }
    return subject.classifications.length === 0
      ? 'none'
      : [{ path: markers.classification, op: 'in', values: subject.classifications }];
  }

  /** The terms joined with OR; a term's models of the record joined with AND. */
  private _boundaries(subject: RecordSubject, markers: RecordMarkers): RecordCondition[] | 'none' {
    if (subject.boundaries === undefined || Object.keys(markers.boundaries).length === 0) {
      return [];
    }
    const branches: RecordCondition[][] = [];
    for (const term of subject.boundaries) {
      const branch: RecordCondition[] = [];
      let isEmpty = false;
      for (const [model, ids] of Object.entries(term)) {
        const path = markers.boundaries[model];
        if (path === undefined) {
          continue;
        }
        if (ids.length === 0) {
          isEmpty = true;
          break;
        }
        branch.push({ path, op: 'in', values: ids });
      }
      if (isEmpty) {
        continue;
      }
      if (branch.length === 0) {
        // A term on models the record does not carry does not restrict it.
        return [];
      }
      branches.push(branch);
    }
    return anyOf(branches);
  }
}

/** The record rules of the process. */
export const recordAccess: RecordAccess = new RecordAccessImpl();

function authorizeDef(name: string, key: typeof QUERY_ACTION) {
  return builtin(`leyyo.security.${name}`, () =>
    securityMiddleware(
      defineCheck<string>({
        fqn: `leyyo.security.${name}`,
        contexts: SECURED_CONTEXTS,
        tags: ['security'],
        // The subject source may read the claims and what IAM granted.
        after: [Authenticate, LoadPermissions],
        failure: FORBIDDEN,
        validate: (action) => {
          if (action.trim() === '') {
            throw new DeveloperError(
              'leyyo.security.record.no-action',
              `@${name} needs an action`,
              {
                hint: 'The records are filtered by what the caller may do with them (see, update, ...).',
                fix: `Name the action: @${name}('see').`,
              },
            );
          }
        },
        callback: (ctx: HandlerContext, action: string) => {
          ctx.set(key, action);
          return true;
        },
      }),
    ),
  );
}

const authorizeQueryDef = authorizeDef('AuthorizeQuery', QUERY_ACTION);
/**
 * Lists and reports of the call read only the records the caller may act on with the action:
 * the conditions of `recordAccess` go into their query, so `limit`, `offset` and `total` stay
 * right (`@leyyo/security-entity` applies them to the repositories of `@leyyo/entity`).
 */
export const AuthorizeQuery = authorizeQueryDef.factory((action: string) =>
  authorizeQueryDef.decorate(action),
);

const authorizeRecordDef = authorizeDef('AuthorizeRecord', RECORD_ACTION);
/**
 * Reads of one record in the call (by id or key) find only a record the caller may act on with
 * the action; another one is not found (404), so a hidden record looks like a missing one. Writes
 * of the call do the same with the record they change, and store no record outside the caller's
 * reach (`@leyyo/security-entity` applies it to `@leyyo/entity`).
 */
export const AuthorizeRecord = authorizeRecordDef.factory((action: string) =>
  authorizeRecordDef.decorate(action),
);

lifecycleExtensions.add({
  name: 'leyyo.security.record-access',
  attach: () => {
    recordAccess.verify();
    // The classes of a unit loaded after the start are checked before they serve.
    return catalog.onLoaded(({ classes }) => {
      recordAccess.verify(classes);
    });
  },
});
