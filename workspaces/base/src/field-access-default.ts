// leyyo-define:literal
const ITEMS = ['open', 'deny'] as const;
/**
 * What an operation of a field without an allow rule for it is: `open` (the default) or `deny`,
 * as CASL refuses a field until a rule allows it (nvl-1017).
 */
export type FieldAccessDefault = (typeof ITEMS)[number];
/** Every `FieldAccessDefault`. */
export const FieldAccessDefaultItems: readonly [FieldAccessDefault, ...FieldAccessDefault[]] =
  ITEMS;
