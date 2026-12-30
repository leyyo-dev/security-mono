// leyyo-define:literal
const ITEMS = ['started', 'succeeded', 'failed', 'refused'] as const;
/**
 * How the work of an audit event ended: `started` is written before it ran (`before: true`),
 * `refused` is a call the caller may not make (401, 403, 429).
 */
export type AuditOutcome = (typeof ITEMS)[number];
/** How the work of an audit event ended. */
export const AuditOutcomeItems: readonly [AuditOutcome, ...AuditOutcome[]] = ITEMS;
