import { ErrorDef, ServiceUnavailableError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * The key set of the identity provider cannot be fetched or read and no usable copy is kept, or a
 * token names a key (`kid`) the kept copy lacks while the set cannot be fetched again (a new key
 * of a rotation during an outage); params `{ reason, jwksUrl, kid?, status? }`. 503, never the
 * token's fault, so the client tries again instead of signing in anew.
 */
@ErrorDef(FQN, { message: 'Key set unavailable' })
export class KeySetUnavailableError extends ServiceUnavailableError {}
