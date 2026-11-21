// leyyo-define:literal
const ITEMS = ['view', 'set', 'update', 'clear'] as const;
/** What a field rule is about. A write is exactly one of `set`, `update` and `clear`. */
export type FieldOperation = (typeof ITEMS)[number];
/** Every `FieldOperation`. */
export const FieldOperationItems: readonly [FieldOperation, ...FieldOperation[]] = ITEMS;
