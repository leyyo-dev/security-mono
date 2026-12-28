import {
  classOfNode,
  contractNames,
  DeveloperError,
  nameOf,
  parseType,
  refType,
  resolveType,
  testResets,
  typeRecords,
  type AnyClass,
  type RefNode,
  type TypeNode,
} from '@leyyo/core';

/** The types made from another one that hold its fields under their names. */
export const WHOLE_UTILITIES: ReadonlySet<string> = new Set([
  'Partial',
  'Required',
  'MergePatch',
  'Readonly',
  'NonNullable',
  'ReplaceFields',
]);

/** The contract key of a class made by a mapped type: `~pick(velo.Order, [id, total])`. */
const MADE = /^~(partial|merge-patch|required|pick|omit|replace|intersection)\((.*)\)$/s;

/** The classes each class was made from or extends; the records of `types.json` never change. */
let cache = new WeakMap<AnyClass, readonly AnyClass[]>();
let knownCache = new WeakMap<AnyClass, readonly AnyClass[]>();
testResets.register('leyyo.security.mapped-bases', () => {
  cache = new WeakMap();
  knownCache = new WeakMap();
});

/** The parts of a text between the commas outside its brackets. */
function partsOf(text: string): string[] {
  const parts: string[] = [];
  let part = '';
  let depth = 0;
  for (const char of text) {
    depth += '([{<'.includes(char) ? 1 : ')]}>'.includes(char) ? -1 : 0;
    if (char === ',' && depth === 0) {
      parts.push(part.trim());
      part = '';
    } else {
      part += char;
    }
  }
  return [...parts, part.trim()];
}

function classesOfKey(key: string): readonly AnyClass[] {
  const made = MADE.exec(key);
  if (made === null) {
    const cls = key.startsWith('~') ? undefined : classOfNode(refType(key));
    return cls === undefined ? [] : [cls];
  }
  const parts = partsOf(made[2] ?? '');
  // Only an intersection is made of several classes; the rest are names of fields or types.
  return (made[1] === 'intersection' ? parts : parts.slice(0, 1)).flatMap((p) => classesOfKey(p));
}

/**
 * Checks that something defines a type an object of an answer is of: one nothing knows could be a
 * record with a policy, which would go out unasked.
 * @throws {DeveloperError} `leyyo.security.policy.unknown-type`.
 */
export function checkKnown({ name }: RefNode, where: string): void {
  if (!name.includes('.')) {
    return;
  }
  try {
    resolveType(name);
  } catch (e) {
    throw new DeveloperError(
      'leyyo.security.policy.unknown-type',
      `@Authorize cannot tell which policy decides ${name}, named by ${where}: nothing defines it`,
      {
        type: name,
        where,
        cause: e,
        hint: 'A record in an answer is decided by the policy of its type or of a type it extends. The type has no class and no record in types.json: the file is missing or older than the source, or the module of the class is not loaded.',
        fix: `Run leyyo extract and ship assets/leyyo/types.json with the application, or import the module that defines ${name}.`,
      },
    );
  }
}

/**
 * The classes of a type a record extends (`Omit<velo.Order, 'note'>`), aliases resolved. `where`
 * names it for the error of a type nothing defines; without it such a type is left out.
 */
function classesOfType(
  node: TypeNode,
  where: string | undefined,
  seen: ReadonlySet<string> = new Set(),
): readonly AnyClass[] {
  if (node.kind === 'intersection' || node.kind === 'union') {
    return node.items.flatMap((i) => classesOfType(i, where, seen));
  }
  if (node.kind !== 'ref' || seen.has(node.name)) {
    return [];
  }
  const [base] = node.args;
  if (
    base !== undefined &&
    (WHOLE_UTILITIES.has(node.name) || ['Pick', 'Omit'].includes(node.name))
  ) {
    return classesOfType(base, where, seen);
  }
  const cls = classOfNode(node);
  if (cls !== undefined) {
    return [cls];
  }
  const alias = node.name.includes('.') ? typeRecords.find(node.name)?.alias : undefined;
  if (alias !== undefined) {
    return classesOfType(parseType(alias), where, new Set([...seen, node.name]));
  }
  if (where !== undefined) {
    checkKnown(node, where);
  }
  return [];
}

/**
 * The classes a class was made from: `Order` of `PickType(Order, ['id'])`, also of a class that
 * extends it, which `@leyyo/core` tells only in the key that names the type in contracts; and the
 * ones the record of an interface DTO or of an `@Infer` class extends in `types.json`, which has no
 * prototype to follow.
 */
function basesOf(cls: AnyClass): readonly AnyClass[] {
  let bases = cache.get(cls);
  if (bases === undefined) {
    bases = readBases(cls, true);
    cache.set(cls, bases);
  }
  return bases;
}

/**
 * `basesOf` for the field rules, which every answer asks: a parent nothing defines has no rules to
 * give, so it is left out here instead of failing an answer without `@Authorize`.
 */
export function knownBasesOf(cls: AnyClass): readonly AnyClass[] {
  let bases = knownCache.get(cls);
  if (bases === undefined) {
    bases = readBases(cls, false);
    knownCache.set(cls, bases);
  }
  return bases;
}

function readBases(cls: AnyClass, isStrict: boolean): readonly AnyClass[] {
  const found = new Set<AnyClass>();
  for (
    let current: unknown = cls;
    typeof current === 'function' && current !== Function.prototype;
    current = Object.getPrototypeOf(current)
  ) {
    const key = contractNames.keyOfClass(current as AnyClass);
    const where = isStrict ? nameOf(current) : undefined;
    const own = key.startsWith('~')
      ? classesOfKey(key)
      : (typeRecords.find(key)?.extends ?? []).flatMap((entry) =>
          classesOfType(parseType(entry), where),
        );
    own.forEach((base) => found.add(base));
  }
  found.delete(cls);
  return [...found];
}

/**
 * The classes whose policies decide a record of a class: the class itself when it has a policy, its
 * own or a parent's; else the nearest ones with a policy it was made from or extends, at any depth.
 */
export function policedClassesOf(
  cls: AnyClass,
  hasPolicy: (cls: AnyClass) => boolean,
): readonly AnyClass[] {
  const policed = new Set<AnyClass>();
  // Each once: the records of types.json may extend each other in a circle.
  const seen = new Set([cls]);
  for (const current of seen) {
    if (hasPolicy(current)) {
      policed.add(current);
    } else {
      basesOf(current).forEach((base) => seen.add(base));
    }
  }
  return [...policed];
}
