// leyyo-define:literal
const ITEMS = [
  'access',
  'create',
  'read',
  'update',
  'delete',
  'share',
  'export',
  'reveal',
  'sign-in',
  'sign-out',
  'configure',
  'hold',
] as const;
/**
 * What sort of work an audit event is about, whatever its action is called: a receiver groups and
 * maps events by it. `access` is a call that never reached the work, `reveal` a secret shown, `hold` records held back
 * from deletion or let go.
 */
export type AuditKind = (typeof ITEMS)[number];
/** The sorts of work of the audit events. */
export const AuditKindItems: readonly [AuditKind, ...AuditKind[]] = ITEMS;
