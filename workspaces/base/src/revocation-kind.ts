// leyyo-define:literal
const ITEMS = ['session', 'token', 'grants'] as const;
/**
 * What a revocation of the central application takes back: a session (`sid`), one token (`jti`) or
 * the loaded grants of a user.
 */
export type RevocationKind = (typeof ITEMS)[number];
/** Every `RevocationKind`. */
export const RevocationKindItems: readonly [RevocationKind, ...RevocationKind[]] = ITEMS;
