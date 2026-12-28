import { builtin, DeveloperError, registry, type AnyClass } from '@leyyo/core';
import { FQN } from './leyyo/namespace.ts';

/**
 * What the markers of a record class say: which field holds the owner, the parent record, the
 * classification and each boundary, and which records it may contain. Metadata only: the meaning
 * (record checks, list filters) comes from the provider a product registers, and the store guards
 * the marked fields on a caller's writes (`@leyyo/entity`: the permission `set-marker`).
 */
export interface RecordMarkers {
  /** The field of the owner (`@Owner`), the user who is never denied. */
  readonly owner: string | undefined;
  /** The field of the parent record (`@Parent`), the way inheritance goes down. */
  readonly parent: string | undefined;
  /** The field of the classification (`@Classification`), compared with the clearance. */
  readonly classification: string | undefined;
  /** The field of each boundary model (`@Boundary('location')`), by model. */
  readonly boundaries: Readonly<Record<string, string>>;
  /** The record classes this one may contain (`@ContainsRecord`), so it may be their parent. */
  readonly contains: readonly AnyClass[];
}

/** A record class, or a function giving it, for classes defined later in the file. */
export type RecordClassRef = AnyClass | (() => AnyClass);

/** Reads the markers of record classes. */
export interface RecordMarking {
  /**
   * The markers of a record class, with those of its parents; read once, then kept.
   * @throws {DeveloperError} `leyyo.security.record.marker-twice` when two fields carry the same
   * marker (or the same boundary model).
   */
  of(cls: AnyClass): RecordMarkers;
  /** Whether the class carries any record marker. */
  isMarked(cls: AnyClass): boolean;
}

function fieldMarker(name: string) {
  return builtin(`leyyo.security.${name}`, () =>
    registry.define({
      fqn: `leyyo.security.${name}`,
      targets: ['field'],
      inherit: 'inherit',
      tags: ['security', 'record-marker'],
    }),
  );
}

const ownerDef = fieldMarker('Owner');
/** Marks the field holding the owner of the record (a user id); one per record class. */
export const Owner = ownerDef.factory(() => ownerDef.decorate());

const parentDef = fieldMarker('Parent');
/** Marks the field holding the parent record (its id); one per record class. */
export const Parent = parentDef.factory(() => parentDef.decorate());

const classificationDef = fieldMarker('Classification');
/** Marks the field holding the classification of the record (public, confidential, ...). */
export const Classification = classificationDef.factory(() => classificationDef.decorate());

const boundaryDef = builtin(FQN.of('Boundary'), () =>
  registry.define<string, 'field'>({
    fqn: FQN.of('Boundary'),
    targets: ['field'],
    inherit: 'inherit',
    tags: ['security', 'record-marker'],
    validate: (model) => {
      if (model.trim() === '') {
        throw new DeveloperError('leyyo.security.record.no-model', '@Boundary needs a model', {
          hint: 'A boundary is a business object of a model (location, customer, ...); the grants are restricted by model.',
          fix: "Name the model: @Boundary('location').",
        });
      }
    },
  }),
);
/**
 * Marks the field holding a boundary of the record, a business object of the model:
 * `@Boundary('location') locationId`. A fact of the record, never an actor.
 */
export const Boundary = boundaryDef.factory((model: string) => boundaryDef.decorate(model));

const containsDef = builtin(FQN.of('ContainsRecord'), () =>
  registry.define<RecordClassRef, 'class'>({
    fqn: FQN.of('ContainsRecord'),
    targets: ['class'],
    repeat: 'multiple',
    inherit: 'inherit',
    tags: ['security', 'record-marker'],
    validate: (ref) => {
      if (typeof ref !== 'function') {
        throw new DeveloperError(
          'leyyo.security.record.no-class',
          '@ContainsRecord needs a record class',
          {
            hint: 'A record may be the parent of the records it declares; opt-in per entity.',
            fix: '@ContainsRecord(Task), or @ContainsRecord(() => Task) for a class defined later.',
          },
        );
      }
    },
  }),
);
/**
 * Declares that a record may contain records of another class (`@ContainsRecord(Task)` on `Project`), so
 * their ACL may inherit from it through `@Parent`.
 */
export const ContainsRecord = containsDef.factory((record: RecordClassRef) =>
  containsDef.decorate(record),
);

/** Whether a ref is a class (has a prototype of its own) rather than a function giving one. */
function classOf(ref: RecordClassRef): AnyClass {
  return Object.prototype.hasOwnProperty.call(ref, 'prototype') && ref.prototype !== undefined
    ? (ref as AnyClass)
    : (ref as () => AnyClass)();
}

class RecordMarkingImpl implements RecordMarking {
  private readonly _cache = new WeakMap<AnyClass, RecordMarkers>();

  of(cls: AnyClass): RecordMarkers {
    let markers = this._cache.get(cls);
    if (markers === undefined) {
      markers = this._read(cls);
      this._cache.set(cls, markers);
    }
    return markers;
  }

  isMarked(cls: AnyClass): boolean {
    return registry.decoratorsOf(cls, { tags: ['record-marker'] }).length > 0;
  }

  private _read(cls: AnyClass): RecordMarkers {
    // No prototype: the models come from IAM data, so `constructor` must find nothing.
    const boundaries: Record<string, string> = Object.create(null) as Record<string, string>;
    for (const entry of registry.decoratorsOf(cls, { def: boundaryDef })) {
      const model = entry.options as string;
      if (entry.member === undefined) {
        continue;
      }
      if (boundaries[model] !== undefined && boundaries[model] !== entry.member) {
        throw this._twice(cls, `Boundary('${model}')`, [boundaries[model], entry.member]);
      }
      boundaries[model] = entry.member;
    }
    return Object.freeze({
      owner: this._field(cls, ownerDef, 'Owner'),
      parent: this._field(cls, parentDef, 'Parent'),
      classification: this._field(cls, classificationDef, 'Classification'),
      boundaries: Object.freeze(boundaries),
      contains: Object.freeze(
        registry
          .decoratorsOf(cls, { def: containsDef })
          .map((e) => classOf(e.options as RecordClassRef)),
      ),
    });
  }

  private _field(cls: AnyClass, def: typeof ownerDef, name: string): string | undefined {
    const members = [
      ...new Set(
        registry
          .decoratorsOf(cls, { def })
          .flatMap((e) => (e.member === undefined ? [] : [e.member])),
      ),
    ];
    if (members.length > 1) {
      throw this._twice(cls, name, members);
    }
    return members[0];
  }

  private _twice(cls: AnyClass, marker: string, fields: readonly string[]): DeveloperError {
    return new DeveloperError(
      'leyyo.security.record.marker-twice',
      `@${marker} is on more than one field of ${cls.name}`,
      {
        record: cls.name,
        marker,
        fields: [...fields],
        hint: 'A record has one owner, one parent, one classification and one boundary per model.',
        fix: `Keep @${marker} on one field of ${cls.name}: ${fields.join(' or ')}.`,
      },
    );
  }
}

/** The reader of the record markers. */
export const recordMarking: RecordMarking = new RecordMarkingImpl();
