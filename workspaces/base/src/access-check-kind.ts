// leyyo-define:literal
const ITEMS = ['permission', 'role', 'group', 'scope', 'gate'] as const;
/** What a check of the application asks of the caller (`accessCatalog`). */
export type AccessCheckKind = (typeof ITEMS)[number];
/** Every `AccessCheckKind`. */
export const AccessCheckKindItems: readonly [AccessCheckKind, ...AccessCheckKind[]] = ITEMS;
