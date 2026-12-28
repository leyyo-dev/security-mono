import { Config, Field } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * Where a record keeps the token lists of its ACL, read from `SECURITY_RECORD_*`; the ACL service
 * writes them, the record conditions of `recordAccess` read them.
 */
@Config(FQN, { prefix: 'SECURITY_RECORD' })
export class RecordAccessConfig {
  /** `SECURITY_RECORD_ALLOW_TOKENS`: the tokens that may act on the record; empty is open. */
  @Field('string')
  allowTokens = '_auth.allowTokens';
  /** `SECURITY_RECORD_DENY_TOKENS`: the tokens that may never act on it (the owner may). */
  @Field('string')
  denyTokens = '_auth.denyTokens';
  /** `SECURITY_RECORD_INHERIT_LINEAGE`: the parents whose allow the record inherits. */
  @Field('string')
  inheritLineage = '_auth.inheritLineage';
  /** `SECURITY_RECORD_LINEAGE`: every parent above it, whose deny it always inherits. */
  @Field('string')
  lineage = '_auth.lineage';
}
