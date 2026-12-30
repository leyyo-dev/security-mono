import { Config, Field } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The settings of the audit events, read from `SECURITY_AUDIT_*`. */
@Config(FQN, { prefix: 'SECURITY_AUDIT' })
export class AuditConfig {
  /**
   * `SECURITY_AUDIT_ADDRESS`: whether an event tells the address the call came from. It is
   * personal data, and what an investigation of an attack starts with.
   */
  @Field('boolean')
  address = true;
  /** `SECURITY_AUDIT_MAX_WAITING`: the most events kept while no receiver takes them; the oldest go first. */
  @Field('leyyo.core.Integer')
  maxWaiting = 10_000;
}
