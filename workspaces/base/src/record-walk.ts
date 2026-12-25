import {
  classNode,
  classOfNode,
  extraModeOf,
  fieldGuard,
  fieldsOf,
  formatType,
  genericsOf,
  isDto,
  isShape,
  nameOf,
  substituteType,
  toNode,
  typeRecords,
  type AnyClass,
  type FieldSpec,
  type RefNode,
  type TypeNode,
  unionType,
} from '@leyyo/core';
import { checkKnown, policedClassesOf, WHOLE_UTILITIES } from './mapped-bases.ts';

/** Whether a value is a plain object (a row, an interface DTO), not an instance of a class. */
export function isPlain(value: object): boolean {
  const proto = Object.getPrototypeOf(value) as object | null;
  return proto === null || proto === Object.prototype;
}

/** The class of an instance; `undefined` for a plain object. */
export function classOf(value: object): AnyClass | undefined {
  if (isPlain(value)) {
    return undefined;
  }
  const { constructor } = Object.getPrototypeOf(value) as { readonly constructor?: unknown };
  return typeof constructor === 'function' ? (constructor as AnyClass) : undefined;
}

/** Whether the value says itself what of it leaves. */
export function hasToJson(value: object): value is { toJSON(key: string): unknown } {
  return 'toJSON' in value && typeof value.toJSON === 'function';
}

/** Whether something of the value leaves as an object: JSON also asks the `toJSON` of a function. */
export function isWritable(value: unknown): value is object {
  return (
    (typeof value === 'object' && value !== null) ||
    (typeof value === 'function' && hasToJson(value))
  );
}

/** The class of a type node that names one: a class with the FQN, or the class of the shape. */
export function classOfName(node: TypeNode): AnyClass | undefined {
  return node.kind === 'ref' ? classOfNode(node) : undefined;
}

/** The types of a union beside `undefined` and `null`; another type as it is. */
export function presentOf(node: TypeNode): readonly TypeNode[] {
  return node.kind === 'union'
    ? node.items.filter(
        (i) =>
          !(i.kind === 'literal' && i.value === null) &&
          !(i.kind === 'ref' && ['undefined', 'null', 'void'].includes(i.name)),
      )
    : [node];
}

/** The type of what a list, a set, a map or a dictionary type holds. */
export function elementOf(node: TypeNode): TypeNode | undefined {
  if (node.kind === 'array') {
    return node.item;
  }
  if (node.kind !== 'ref') {
    return undefined;
  }
  return ['Array', 'List', 'Set'].includes(node.name)
    ? node.args[0]
    : ['Map', 'Record'].includes(node.name)
      ? node.args[1]
      : undefined;
}

/**
 * Whether a value of the type may go out as it is: under the type `object` an older `@leyyo/core`
 * sends every field, also the ones a field rule, a view or `@Exclude` hides elsewhere.
 */
export function isObjectType(node: TypeNode): boolean {
  return presentOf(node).some((n) => n.kind === 'ref' && n.name === 'object');
}

/** The type of a field of a use of a DTO type (`Page<Order>`), its type arguments filled in. */
export function fieldNodeOf(field: FieldSpec, cls: AnyClass, use: TypeNode): TypeNode {
  const { params, bound } = genericsOf(cls);
  if (params.length === 0 && bound.size === 0) {
    return field.node;
  }
  const bindings = new Map(bound);
  params.forEach((param, index) => {
    const arg = use.kind === 'ref' ? use.args[index] : undefined;
    if (arg !== undefined) {
      bindings.set(param, arg);
    }
  });
  return substituteType(field.node, bindings);
}

/** Tells an object of a record class by its fields. */
export class RecordShape {
  /** The names of the fields of the class. */
  readonly fields: ReadonlySet<string>;
  /** The fields a rule can hide from somebody. */
  private readonly _hidden: readonly string[];
  /** The fields every record has. */
  private readonly _required: readonly FieldSpec[];

  constructor(cls: AnyClass) {
    const specs = fieldsOf(cls);
    this.fields = new Set(specs.map((f) => f.name));
    this._hidden = specs.map((f) => f.name).filter((n) => fieldGuard.mayHide(cls, n));
    this._required = specs.filter(
      (f) =>
        !(f.node.kind === 'union' ? f.node.items : [f.node]).some(
          (i) => i.kind === 'ref' && ['undefined', 'unknown', 'any'].includes(i.name),
        ),
    );
  }

  /**
   * Whether an object may be a record: it has a field that a rule can hide, or every field a
   * record always has. One shared name (`id`) says nothing, unless the class requires no field.
   */
  isRecord(value: object): boolean {
    const isThere = (name: string): boolean => Object.hasOwn(value, name);
    return (
      this._hidden.some(isThere) ||
      (this._required.length > 0
        ? this._required.every((f) => isThere(f.name))
        : [...this.fields].some(isThere))
    );
  }

  /** Whether an object may be a part of a record (`Partial<Order>`): it has one of its fields. */
  isPart(value: object): boolean {
    return [...this.fields].some((f) => Object.hasOwn(value, f)) && this.hasLiterals(value, true);
  }

  /**
   * The fields a record of the class would have, or may have and a type made from it leaves out,
   * that the object does not hold: a rule that reads one would decide on `undefined`.
   */
  absentIn(value: object, isKept: (field: string) => boolean): string[] {
    const required = new Set(this._required.map((f) => f.name));
    return [...this.fields].filter(
      (f) => Reflect.get(value, f) === undefined && (required.has(f) || !isKept(f)),
    );
  }

  /** Whether each literal field (`type: 'car'`) has its value: tells the members of a union apart. */
  hasLiterals(value: object, isPartial = false): boolean {
    return this._required.every((f) => {
      const members = f.node.kind === 'union' ? f.node.items : [f.node];
      const given: unknown = Reflect.get(value, f.name);
      return (
        (isPartial && given === undefined) ||
        members.some((m) => m.kind !== 'literal') ||
        members.some((m) => m.kind === 'literal' && m.value === given)
      );
    });
  }
}

/** The fields of its class a record does not hold, for a type made from the class. */
export interface AbsentFields {
  readonly names: ReadonlySet<string>;
  /** The ones a rule read: it decided on `undefined`, so the record is denied. */
  readonly read: Set<string>;
}

/** What the walk of an answer asks of `@Authorize`. */
export interface RecordWalkRules {
  /** The record class of the answer, which its open parts are searched for. */
  readonly record: AnyClass | undefined;
  /** The view of the answer (`VIEW`). */
  readonly view: string | undefined;
  /** Fields of a record of the answer the handler vouches for. */
  readonly vouched: readonly string[];
  /** Whether a denied record is left out with its entry of a list; else it refuses the answer. */
  readonly isFiltering: boolean;
  /** Whether the output is an `object`, see `isObjectType`: what it may hide is checked too. */
  readonly isWhole: boolean;
  hasPolicy(cls: AnyClass): boolean;
  /** Whether the caller may see the record; without `absent` asked once for each of the answer. */
  isAllowed(cls: AnyClass, record: object, absent?: AbsentFields): Promise<boolean>;
  /** The refusal of an answer with a denied record in the field; `read` of its absent fields. */
  denied(cls: AnyClass, field: string, read: readonly string[]): Error;
  /** Tells that an entry of a list is left out for a denied record in the field. */
  leftOut(cls: AnyClass, field: string, read: readonly string[]): void;
  /** The error of an answer nested too deep to be read. */
  tooDeep(field: string): Error;
}

/** Where a value of an answer stands. */
interface Place {
  /** The type its record class gives it. */
  readonly declared: TypeNode | undefined;
  /** The type the output casts it to; `undefined` where it goes out as it is. */
  readonly cast: TypeNode | undefined;
  /** Whether it stands under the type `object`, which may hide no field. */
  readonly isWhole: boolean;
  /** The class of the nearest record that holds it. */
  readonly holder: AnyClass | undefined;
  /** The named fields that lead to it (`lines[].product`), never a key of data. */
  readonly field: string;
}

/** What is known of a value when it is met. */
interface Met {
  /** It is a record of the answer itself, checked before. */
  readonly isRoot: boolean;
  /** It is what a record is sent as, so no other record. */
  readonly isBody: boolean;
  /** It is the answer of a `toJSON`: JSON asks no other. */
  readonly isWritten: boolean;
}

interface Link {
  readonly key: unknown;
  readonly child: Visit;
  /** Whether it can be left out: an element of a list, a set, a map or a dictionary. */
  readonly isItem: boolean;
  isDropped: boolean;
}

/** A class whose policy decides an object. */
interface Decider {
  readonly cls: AnyClass;
  readonly absent: AbsentFields | undefined;
}

/** A member of the types of an object, and the class it names. */
interface Member {
  readonly node: TypeNode;
  readonly cls: AnyClass;
}

/** One object of the answer at one place. */
interface Visit {
  readonly value: object;
  readonly field: string;
  readonly links: Link[];
  readonly parents: Visit[];
  /** The classes whose policies decide it. */
  records: readonly Decider[];
  /** The one whose policy denied it. */
  deniedBy: Decider | undefined;
  /** The visit whose denied record takes this one out: itself, or one it cannot leave without. */
  goneBy: Visit | undefined;
  /** What of it leaves, when its `toJSON` says so. */
  answer: Visit | undefined;
  /** Its `toJSON` answers the object itself. */
  isItself: boolean;
  /** The interface DTO a plain object stands for, whose copy loses the mark of its cast. */
  shape: AnyClass | undefined;
  isChanged: boolean;
  copy: object | undefined;
}

/** As deep as the output pipeline casts an answer. */
const MAX_DEPTH = 64;

/** The types no object is of. */
const SCALARS: ReadonlySet<string> = new Set(['string', 'number', 'boolean', 'bigint', 'symbol']);

function isScalar(node: TypeNode): boolean {
  return node.kind === 'literal' || (node.kind === 'ref' && SCALARS.has(node.name));
}

/**
 * How many rules of an answer run at the same time: enough for a rule that collects the reads of a
 * tick into one, and an end to what one answer asks of a store.
 */
const MAX_RULES_AT_ONCE = 256;

/** Runs `ask` for each item, a few hundred at once; after the first error it starts no more. */
export async function askAll<T>(
  items: readonly T[],
  ask: (item: T) => Promise<void>,
): Promise<void> {
  const rest = items.values();
  let isFailed = false;
  const run = async (): Promise<void> => {
    for (const item of rest) {
      try {
        await ask(item);
      } catch (e) {
        isFailed = true;
        throw e;
      }
      if (isFailed) {
        return;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(MAX_RULES_AT_ONCE, items.length) }, run));
}

const UNTOLD: Met = { isRoot: false, isBody: false, isWritten: false };

/**
 * Finds the records in the named fields of the records of an answer, at any depth, and leaves out
 * the denied ones: from a list they are dropped, in copies of what holds them, so the objects of
 * the handler stay as they are; one in a single field takes the nearest entry of a list above it
 * with it, and refuses the answer when there is none. Only what leaves is read:
 * not a field the output type drops, nor one a view or a field rule hides, and of an object with
 * a `toJSON` its answer. Made for one answer.
 */
export class RecordWalk {
  /** The visits of each object, one for each place that reads it differently. */
  private readonly _met = new Map<object, { place: Place; met: Met; visit: Visit }[]>();
  private readonly _asked: Visit[] = [];
  private readonly _shapes = new Map<AnyClass, RecordShape>();
  private readonly _viewers = new Map<AnyClass, (field: string) => boolean>();
  private readonly _fieldNodes = new Map<TypeNode, ReadonlyMap<string, TypeNode>>();
  private readonly _classNodes = new Map<AnyClass, TypeNode>();
  private readonly _aliases = new Map<string, TypeNode | undefined>();
  /** One node for each type made of type arguments, so a type that holds itself is met again. */
  private readonly _nodes = new Map<string, TypeNode>();
  /** The nodes of classes a utility type was made from, with the fields it kept. */
  private readonly _kept = new WeakMap<TypeNode, (field: string) => boolean>();
  private readonly _utilities = new Map<TypeNode, readonly TypeNode[]>();
  private readonly _policed = new Map<AnyClass, readonly AnyClass[]>();

  constructor(private readonly _rules: RecordWalkRules) {}

  /**
   * What leaves of allowed records, each in its place: the record itself, or a copy without the
   * denied records in its lists; `undefined` for one that is left out of the list of the answer
   * (`isList`). `cast` is the type the output casts a record to.
   */
  async leaving(
    records: readonly object[],
    cast: TypeNode | undefined,
    isList: boolean,
  ): Promise<(object | undefined)[]> {
    const roots = records.map((r) => this._root(r, cast));
    if (this._asked.length === 0) {
      return [...records];
    }
    await askAll(
      this._asked.flatMap((visit) => visit.records.map((decider) => ({ visit, decider }))),
      async ({ visit, decider }) => {
        if (!(await this._rules.isAllowed(decider.cls, visit.value, decider.absent))) {
          visit.deniedBy ??= decider;
        }
      },
    );
    if (this._asked.every((v) => v.deniedBy === undefined)) {
      return [...records];
    }
    this._spread(roots);
    const isFiltering = this._rules.isFiltering;
    const refusing = isFiltering
      ? isList
        ? undefined
        : roots.find((r) => r.goneBy !== undefined)?.goneBy
      : this._asked.find((v) => v.deniedBy !== undefined);
    if (refusing !== undefined) {
      const { cls, field, read } = this._causeOf(refusing);
      throw this._rules.denied(cls, field, read);
    }
    this._drop(roots);
    return roots.map((r) => (r.goneBy === undefined ? this._build(r) : undefined));
  }

  /** A record that was allowed: only its named fields are read. */
  private _root(record: object, cast: TypeNode | undefined): Visit {
    const cls = this._dtoOf(classOf(record)) ?? this._rules.record;
    const place: Place = {
      declared: cls === undefined ? undefined : this._classNode(cls),
      cast,
      isWhole: this._rules.isWhole,
      holder: cls,
      field: '',
    };
    const visit = this._visitOf(record, place);
    this._read(visit, place, 0, { isRoot: true, isBody: true, isWritten: false });
    return visit;
  }

  private _visitOf(value: object, place: Place): Visit {
    return {
      value,
      field: place.field,
      links: [],
      parents: [],
      records: [],
      deniedBy: undefined,
      goneBy: undefined,
      answer: undefined,
      isItself: false,
      shape: undefined,
      isChanged: false,
      copy: undefined,
    };
  }

  /** Reads a value; `undefined` when it holds no record. */
  private _walk(value: unknown, place: Place, depth: number, met = UNTOLD): Visit | undefined {
    if (!isWritable(value) || ArrayBuffer.isView(value) || value instanceof Date) {
      return undefined;
    }
    const known = this._met.get(value);
    const same = known?.find(
      ({ place: p, met: m }) =>
        p.declared === place.declared &&
        p.cast === place.cast &&
        p.isWhole === place.isWhole &&
        p.holder === place.holder &&
        m.isRoot === met.isRoot &&
        m.isBody === met.isBody &&
        m.isWritten === met.isWritten,
    );
    if (same !== undefined) {
      return same.visit;
    }
    if (depth > MAX_DEPTH) {
      throw this._rules.tooDeep(place.field);
    }
    const visit = this._visitOf(value, place);
    if (known === undefined) {
      this._met.set(value, [{ place, met, visit }]);
    } else {
      known.push({ place, met, visit });
    }
    this._read(visit, place, depth, met);
    if (visit.records.length > 0) {
      this._asked.push(visit);
    }
    return visit;
  }

  private _link(
    visit: Visit,
    key: unknown,
    value: unknown,
    place: Place,
    depth: number,
    isItem: boolean,
  ): void {
    const child = this._walk(value, place, depth + 1);
    if (child !== undefined) {
      visit.links.push({ key, child, isItem, isDropped: false });
    }
  }

  private _read(visit: Visit, at: Place, depth: number, met: Met): void {
    const { value } = visit;
    const place =
      !at.isWhole && at.cast !== undefined && isObjectType(at.cast) ? { ...at, isWhole: true } : at;
    const declared = this._typesOf(place.declared);
    const cast = this._typesOf(place.cast);
    const castNodes = this._castsOf(cast);
    const isCast = castNodes.length > 0 && castNodes.every((n) => this._isClosed(n));
    const own = classOf(value);
    // A record whose `toJSON` answers another one sends that one.
    const isOther = met.isWritten && own !== undefined && this._policedOf(own).length > 0;
    if (
      (!met.isBody || isOther) &&
      !(Array.isArray(value) || value instanceof Set || value instanceof Map)
    ) {
      visit.records = this._recordsOf(value, declared, cast, place.holder);
    }
    const isRecord = met.isBody || visit.records.length > 0;
    if (!isCast && !met.isWritten && hasToJson(value)) {
      const dto = this._dtoOf(own);
      const written = this._visible(value, place.isWhole ? undefined : dto).toJSON('');
      visit.isItself = written === value;
      if (!visit.isItself) {
        // What JSON sends of the object; of a record it is the record again, already told.
        visit.answer = this._walk(
          written,
          { ...place, declared: dto === undefined ? place.declared : this._classNode(dto) },
          depth + 1,
          { isRoot: met.isRoot, isBody: isRecord, isWritten: true },
        );
        // An output other than `object` sends its own fields all the same.
      }
    }
    if (Array.isArray(value) || value instanceof Set) {
      const isTuple = [...declared, ...cast].some((n) => n.kind === 'tuple');
      const same = this._elementPlace(place, declared, cast);
      [...(value as Iterable<unknown>)].forEach((v, index) => {
        const item = isTuple ? this._elementPlace(place, declared, cast, index) : same;
        this._link(visit, value instanceof Set ? v : index, v, item, depth, !isTuple);
      });
      return;
    }
    if (value instanceof Map) {
      const item = this._elementPlace(place, declared, cast);
      for (const [key, v] of value as Map<unknown, unknown>) {
        this._link(visit, key, v, item, depth, true);
      }
      return;
    }
    if ([...declared, ...cast].some((n) => elementOf(n) !== undefined)) {
      const item = this._elementPlace(place, declared, cast);
      for (const key of Object.keys(value)) {
        this._link(visit, key, Reflect.get(value, key), item, depth, true);
      }
      return;
    }
    this._readFields(visit, place, castNodes, depth, met);
  }

  /**
   * The types the output may cast an object to; none when it may go out as it is. Which member of
   * a union the output picks is its own business (`@Discriminator`, `variants`), so all are read.
   */
  private _castsOf(types: readonly TypeNode[]): readonly TypeNode[] {
    if (types.length <= 1) {
      return types;
    }
    const members = types.filter((n) => !isScalar(n));
    return members.every((n) => this._dtoOf(classOfName(n)) !== undefined) ? members : [];
  }

  /** Reads the fields of an object that leave. */
  private _readFields(
    visit: Visit,
    place: Place,
    castNodes: readonly TypeNode[],
    depth: number,
    met: Met,
  ): void {
    const { value } = visit;
    const own = this._dtoOf(classOf(value));
    const declaredTypes = this._typesOf(place.declared);
    const declaredNode = this._memberOf(declaredTypes, visit);
    const record = visit.records[0]?.cls;
    const isDeclared = declaredNode !== undefined && classOfName(declaredNode) === own;
    const teller = own ?? (declaredNode === undefined ? this._dtoOf(record) : undefined);
    const namer = teller === undefined || isDeclared ? declaredNode : this._classNode(teller);
    const named = namer === undefined ? undefined : this._fieldsOfNode(namer);
    const casts = castNodes.flatMap((node) => {
      const cls = this._dtoOf(classOfName(node));
      return cls === undefined ? [] : [{ cls, fields: this._sentOf(node) }];
    });
    const isCast = casts.length > 0;
    const isOpen = !isCast || casts.some(({ cls }) => extraModeOf(cls) === 'allow');
    const castsWith = (key: string): typeof casts => casts.filter(({ fields }) => fields.has(key));
    const isVisible = (key: string): boolean => {
      if (!isCast) {
        return place.isWhole || own === undefined || this._viewerOf(own)(key);
      }
      const naming = castsWith(key);
      return naming.length === 0 ? isOpen : naming.some(({ cls }) => this._viewerOf(cls)(key));
    };
    if (!place.isWhole && !isCast && own === undefined && namer !== undefined) {
      const cls = classOfName(namer);
      visit.shape = cls !== undefined && isShape(cls) ? cls : undefined;
    }
    const holder = record ?? place.holder;
    for (const key of Object.keys(value)) {
      // A key the member told by its fields does not have may be one of another member.
      const declared =
        named?.get(key) ??
        (own === undefined && declaredTypes.length > 1
          ? this._joined(declaredTypes.map((n) => this._fieldsOfNode(n).get(key)))
          : undefined);
      const cast = this._joined(castsWith(key).map(({ fields }) => fields.get(key)));
      const isNamed = declared !== undefined || cast !== undefined;
      if (
        !isVisible(key) ||
        (met.isRoot && this._rules.vouched.includes(key)) ||
        // What a record of the answer does not name was searched before, and holds none.
        (met.isRoot && !met.isWritten && !isNamed)
      ) {
        continue;
      }
      const field = !isNamed ? place.field : place.field === '' ? key : `${place.field}.${key}`;
      this._link(
        visit,
        key,
        Reflect.get(value, key),
        { declared, cast, isWhole: place.isWhole, holder, field },
        depth,
        false,
      );
    }
  }

  /** The DTO type an object is of: of a union, the member that decides it or that its fields fit. */
  private _memberOf(types: readonly TypeNode[], visit: Visit): TypeNode | undefined {
    const deciders = new Set(visit.records.map((d) => d.cls));
    const members = types.flatMap((node) => {
      const cls = this._dtoOf(classOfName(node));
      return cls === undefined ||
        (deciders.size > 0 && !this._policedOf(cls).some((base) => deciders.has(base)))
        ? []
        : [{ node, cls }];
    });
    return (members.find((m) => this._isFitting(m, visit.value)) ?? members[0])?.node;
  }

  /** Whether an object has the fields and the literals of a member of a union. */
  private _isFitting({ node, cls }: Member, value: object): boolean {
    const shape = this._shapeOf(cls);
    return this._kept.has(node)
      ? shape.isPart(value)
      : shape.isRecord(value) && shape.hasLiterals(value);
  }

  /** One type of the types a value may have; `undefined` when none is known. */
  private _joined(types: readonly (TypeNode | undefined)[]): TypeNode | undefined {
    const known = [...new Set(types.filter((n) => n !== undefined))];
    return known.length > 1 ? this._interned(unionType(...known)) : known[0];
  }

  private _elementPlace(
    place: Place,
    declared: readonly TypeNode[],
    cast: readonly TypeNode[],
    index?: number,
  ): Place {
    const itemOf = (nodes: readonly TypeNode[]): TypeNode | undefined =>
      this._joined(
        nodes.map((n) =>
          n.kind === 'tuple' ? (index === undefined ? undefined : n.items[index]) : elementOf(n),
        ),
      );
    return {
      declared: itemOf(declared),
      cast: cast.length === 1 ? itemOf(cast) : undefined,
      isWhole: place.isWhole,
      holder: place.holder,
      field: place.field === '' ? '' : `${place.field}[]`,
    };
  }

  /**
   * The policies that decide an object: the one of its class; else the one its field or the output
   * names; else, in an open part, the record classes whose fields it has. None for no record.
   */
  private _recordsOf(
    value: object,
    declared: readonly TypeNode[],
    cast: readonly TypeNode[],
    holder: AnyClass | undefined,
  ): readonly Decider[] {
    const own = classOf(value);
    if (own !== undefined) {
      const byClass = this._decidersOf({ node: this._classNode(own), cls: own }, value);
      if (byClass.length > 0) {
        return byClass;
      }
    }
    const byField = this._namedIn(declared, value, holder);
    if (byField !== undefined && byField.length > 0) {
      return byField;
    }
    const byOutput = this._namedIn(cast, value, holder);
    if (byOutput !== undefined && byOutput.length > 0) {
      return byOutput;
    }
    if (byField !== undefined || byOutput !== undefined) {
      return [];
    }
    return [...new Set([this._rules.record, holder])].flatMap((cls) =>
      cls !== undefined && this._rules.hasPolicy(cls) && this._shapeOf(cls).isRecord(value)
        ? [{ cls, absent: undefined }]
        : [],
    );
  }

  /** The classes with a policy that types say the object is; `undefined` for an open type. */
  private _namedIn(
    types: readonly TypeNode[],
    value: object,
    holder: AnyClass | undefined,
  ): readonly Decider[] | undefined {
    const members = types
      .flatMap((n) => (n.kind === 'intersection' ? n.items.flatMap((i) => this._typesOf(i)) : [n]))
      .flatMap((node) => {
        const cls = classOfName(node);
        if (cls === undefined && node.kind === 'ref') {
          checkKnown(node, holder === undefined ? 'the output type' : nameOf(holder));
        }
        return cls === undefined ? [] : [{ node, cls }];
      });
    if (members.length === 0) {
      return undefined;
    }
    const records = members.filter(({ cls }) => this._policedOf(cls).length > 0);
    const others = types.filter((n) => !isScalar(n));
    const told =
      others.length === 1 ? records : records.filter((member) => this._isFitting(member, value));
    // An object none of them fits is another member, when there is one.
    const deciding = told.length > 0 || records.length < others.length ? told : records;
    return deciding.flatMap((member) => this._decidersOf(member, value));
  }

  /** The policies that decide an object of a type, with what the type leaves out of their class. */
  private _decidersOf({ node, cls }: Member, value: object): readonly Decider[] {
    const isKept = this._kept.get(node);
    return this._policedOf(cls).map((base) => {
      if (base === cls && isKept === undefined) {
        return { cls: base, absent: undefined };
      }
      const { fields } = this._shapeOf(cls);
      const names = this._shapeOf(base).absentIn(
        value,
        (f) => fields.has(f) && isKept?.(f) !== false,
      );
      return {
        cls: base,
        absent: names.length === 0 ? undefined : { names: new Set(names), read: new Set() },
      };
    });
  }

  private _policedOf(cls: AnyClass): readonly AnyClass[] {
    let policed = this._policed.get(cls);
    if (policed === undefined) {
      policed = policedClassesOf(cls, (c) => this._rules.hasPolicy(c));
      this._policed.set(cls, policed);
    }
    return policed;
  }

  /**
   * The types a value may have: the members of a union, the aliases of `types.json` and the utility
   * types (`Partial<Order>`) resolved.
   */
  private _typesOf(node: TypeNode | undefined, depth = 0): readonly TypeNode[] {
    if (node === undefined) {
      return [];
    }
    return presentOf(node).flatMap((n) => {
      if (n.kind !== 'ref' || depth > MAX_DEPTH) {
        return [n];
      }
      const alias = this._aliasOf(n.name);
      return alias === undefined
        ? (this._madeOf(n, depth) ?? [n])
        : this._typesOf(alias, depth + 1);
    });
  }

  /** The types a utility type was made from, each with the fields it kept; else `undefined`. */
  private _madeOf(node: RefNode, depth: number): readonly TypeNode[] | undefined {
    const [base, names] = node.args;
    const isPick = node.name === 'Pick';
    if (base === undefined || !(isPick || node.name === 'Omit' || WHOLE_UTILITIES.has(node.name))) {
      return undefined;
    }
    let made = this._utilities.get(node);
    if (made === undefined) {
      const keys = new Set(
        this._typesOf(names).flatMap((n) => (n.kind === 'literal' ? [n.value] : [])),
      );
      const isKept = (field: string): boolean =>
        WHOLE_UTILITIES.has(node.name) || keys.has(field) === isPick;
      made = this._typesOf(base, depth + 1).flatMap((n) =>
        (n.kind === 'intersection' ? n.items.flatMap((i) => this._typesOf(i, depth + 1)) : [n]).map(
          (part) => {
            const inner = this._kept.get(part);
            const copy = { ...part };
            this._kept.set(copy, (f) => isKept(f) && inner?.(f) !== false);
            return copy;
          },
        ),
      );
      this._utilities.set(node, made);
    }
    return made;
  }

  private _aliasOf(name: string): TypeNode | undefined {
    if (!name.includes('.')) {
      return undefined;
    }
    if (!this._aliases.has(name)) {
      const alias = typeRecords.find(name)?.alias;
      this._aliases.set(name, alias === undefined ? undefined : this._interned(toNode(alias)));
    }
    return this._aliases.get(name);
  }

  /** Whether the output casts a value to the type, so its own `toJSON` is not asked. */
  private _isClosed(node: TypeNode): boolean {
    return (
      node.kind === 'tuple' ||
      elementOf(node) !== undefined ||
      this._dtoOf(classOfName(node)) !== undefined
    );
  }

  private _dtoOf(cls: AnyClass | undefined): AnyClass | undefined {
    return cls !== undefined && isDto(cls) ? cls : undefined;
  }

  private _classNode(cls: AnyClass): TypeNode {
    let node = this._classNodes.get(cls);
    if (node === undefined) {
      node = this._interned(classNode(cls));
      this._classNodes.set(cls, node);
    }
    return node;
  }

  private _fieldsOfNode(node: TypeNode): ReadonlyMap<string, TypeNode> {
    let nodes = this._fieldNodes.get(node);
    if (nodes === undefined) {
      const cls = classOfName(node);
      nodes = new Map(
        cls === undefined
          ? []
          : fieldsOf(cls).map((f) => [f.name, this._interned(fieldNodeOf(f, cls, node))]),
      );
      this._fieldNodes.set(node, nodes);
    }
    return nodes;
  }

  /** The fields the output sends of a type: without the ones a `Pick` or an `Omit` leaves out. */
  private _sentOf(node: TypeNode): ReadonlyMap<string, TypeNode> {
    const isKept = this._kept.get(node);
    const fields = this._fieldsOfNode(node);
    return isKept === undefined ? fields : new Map([...fields].filter(([name]) => isKept(name)));
  }

  private _interned(node: TypeNode): TypeNode {
    const text = formatType(node);
    const known = this._nodes.get(text);
    if (known === undefined) {
      this._nodes.set(text, node);
    }
    return known ?? node;
  }

  private _shapeOf(cls: AnyClass): RecordShape {
    let shape = this._shapes.get(cls);
    if (shape === undefined) {
      shape = new RecordShape(cls);
      this._shapes.set(cls, shape);
    }
    return shape;
  }

  /** Whether each field of a DTO is sent to the caller, as the output pipeline decides it. */
  private _viewerOf(cls: AnyClass): (field: string) => boolean {
    let viewer = this._viewers.get(cls);
    if (viewer === undefined) {
      const { view } = this._rules;
      const unsent = new Set(
        fieldsOf(cls)
          .filter(
            (f) =>
              f.exclude ||
              (f.expose !== undefined && (view === undefined || !f.expose.keys.includes(view))),
          )
          .map((f) => f.name),
      );
      const isSeen = fieldGuard.viewerOf(cls);
      viewer = (field) => !unsent.has(field) && isSeen(field);
      this._viewers.set(cls, viewer);
    }
    return viewer;
  }

  /** The object as its `toJSON` finds it: without the fields the output pipeline hides. */
  private _visible<T extends object>(value: T, cls: AnyClass | undefined): T {
    const isVisible = cls === undefined ? undefined : this._viewerOf(cls);
    const hidden = isVisible === undefined ? [] : Object.keys(value).filter((k) => !isVisible(k));
    return hidden.length === 0 ? value : this._copyOf(value, hidden, []);
  }

  /**
   * Marks what cannot leave: a denied record, and what holds one other than as an entry of a list,
   * up to the nearest entry. A circle ends, since each object is marked once.
   */
  private _spread(roots: readonly Visit[]): void {
    const holders = new Map<Visit, Visit[]>();
    const holds = (holder: Visit, child: Visit): void => {
      const known = holders.get(child);
      if (known === undefined) {
        holders.set(child, [holder]);
      } else {
        known.push(holder);
      }
    };
    for (const visit of [...roots, ...[...this._met.values()].flat().map((m) => m.visit)]) {
      if (visit.answer !== undefined) {
        holds(visit, visit.answer);
      }
      visit.links
        .filter((l) => !l.isItem)
        .forEach((l) => {
          holds(visit, l.child);
        });
    }
    const gone = this._asked.filter((v) => v.deniedBy !== undefined);
    gone.forEach((visit) => {
      visit.goneBy = visit;
    });
    // The list grows while it is read.
    for (const visit of gone) {
      for (const holder of holders.get(visit) ?? []) {
        if (holder.goneBy === undefined) {
          holder.goneBy = visit.goneBy;
          gone.push(holder);
        }
      }
    }
  }

  /** Marks the entries that are left out, and every object that holds something of them. */
  private _drop(roots: readonly Visit[]): void {
    const open = roots.filter((r) => r.goneBy === undefined);
    roots.forEach((r) => {
      this._tell(r);
    });
    const reached = new Set<Visit>(open);
    const changed: Visit[] = [];
    const reach = (from: Visit, child: Visit): void => {
      child.parents.push(from);
      if (!reached.has(child)) {
        reached.add(child);
        open.push(child);
      }
    };
    for (let visit = open.pop(); visit !== undefined; visit = open.pop()) {
      if (visit.answer !== undefined) {
        reach(visit, visit.answer);
      }
      for (const link of visit.links) {
        if (link.child.goneBy === undefined) {
          reach(visit, link.child);
        } else {
          // Only an entry: what holds a gone object in another way is gone too.
          link.isDropped = true;
          changed.push(visit);
          this._tell(link.child);
        }
      }
    }
    for (let visit = changed.pop(); visit !== undefined; visit = changed.pop()) {
      if (!visit.isChanged) {
        visit.isChanged = true;
        visit.parents.forEach((p) => changed.push(p));
      }
    }
  }

  /** Tells of an entry left out for a record in it; one denied itself is dropped as in any list. */
  private _tell({ goneBy, deniedBy }: Visit): void {
    if (goneBy !== undefined && deniedBy === undefined) {
      const { cls, field, read } = this._causeOf(goneBy);
      this._rules.leftOut(cls, field, read);
    }
  }

  private _causeOf({ deniedBy, field }: Visit): {
    readonly cls: AnyClass;
    readonly field: string;
    readonly read: readonly string[];
  } {
    return { cls: deniedBy?.cls ?? Object, field, read: [...(deniedBy?.absent?.read ?? [])] };
  }

  /** What leaves of a visited object: itself, or a copy when something in it is left out. */
  private _build(visit: Visit): object {
    if (!visit.isChanged) {
      return visit.value;
    }
    if (visit.copy !== undefined) {
      return visit.copy;
    }
    const { value } = visit;
    const links = new Map(visit.links.map((l) => [l.key, l]));
    // Kept before its parts are made: one of them may hold it again.
    if (Array.isArray(value)) {
      const items = value as unknown[];
      const copy: unknown[] = [];
      Object.setPrototypeOf(copy, Object.getPrototypeOf(value) as object);
      visit.copy = copy;
      for (let index = 0; index < items.length; index++) {
        const link = links.get(index);
        if (link?.isDropped !== true) {
          copy.push(link === undefined ? items[index] : this._build(link.child));
        }
      }
      return this._answering(visit, copy);
    }
    if (value instanceof Set) {
      const copy = new Set<unknown>();
      Object.setPrototypeOf(copy, Object.getPrototypeOf(value) as object);
      visit.copy = copy;
      for (const item of value as Set<unknown>) {
        const link = links.get(item);
        if (link?.isDropped !== true) {
          copy.add(link === undefined ? item : this._build(link.child));
        }
      }
      return this._answering(visit, copy);
    }
    if (value instanceof Map) {
      const copy = new Map<unknown, unknown>();
      Object.setPrototypeOf(copy, Object.getPrototypeOf(value) as object);
      visit.copy = copy;
      for (const [key, item] of value as Map<unknown, unknown>) {
        const link = links.get(key);
        if (link?.isDropped !== true) {
          copy.set(key, link === undefined ? item : this._build(link.child));
        }
      }
      return this._answering(visit, copy);
    }
    const isVisible = visit.shape === undefined ? undefined : this._viewerOf(visit.shape);
    const changed = visit.links.filter((l) => !l.isDropped && l.child.isChanged);
    const copy = this._copyOf(
      value,
      [
        'toJSON',
        ...visit.links.filter((l) => l.isDropped).map((l) => String(l.key)),
        // The mark of a cast shape stays with the original, and the output pipeline hides by it.
        ...(isVisible === undefined ? [] : Object.keys(value).filter((k) => !isVisible(k))),
      ],
      changed.map((l) => String(l.key)),
    );
    visit.copy = copy;
    for (const link of changed) {
      Reflect.set(copy, String(link.key), this._build(link.child));
    }
    return this._answering(visit, copy);
  }

  /** The copy of an object, whose `toJSON` answers what the one of the object did. */
  private _answering(visit: Visit, copy: object): object {
    const { value, answer, isItself } = visit;
    const own: unknown = Object.hasOwn(value, 'toJSON') ? Reflect.get(value, 'toJSON') : undefined;
    // Asked before; the copy could not answer from private fields.
    const built = isItself ? copy : answer === undefined ? undefined : this._build(answer);
    if (built !== undefined || own !== undefined) {
      Object.defineProperty(copy, 'toJSON', {
        value: built === undefined ? own : () => built,
        configurable: true,
        enumerable: Object.prototype.propertyIsEnumerable.call(value, 'toJSON'),
      });
    }
    return copy;
  }

  /** A copy of the same class without the keys `left`; the keys `open` can be set, in their order. */
  private _copyOf<T extends object>(value: T, left: readonly string[], open: readonly string[]): T {
    const properties = Object.getOwnPropertyDescriptors(value) as Record<
      string,
      PropertyDescriptor
    >;
    for (const key of left) {
      Reflect.deleteProperty(properties, key);
    }
    for (const key of open) {
      if (Object.hasOwn(properties, key)) {
        properties[key] = {
          value: undefined,
          writable: true,
          enumerable: true,
          configurable: true,
        };
      }
    }
    return Object.create(Object.getPrototypeOf(value) as object | null, properties) as T;
  }
}
