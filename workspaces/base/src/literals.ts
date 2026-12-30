import { defineLiteral } from '@leyyo/core';
import { AccessCheckKindItems } from './access-check-kind.ts';
import { FieldAccessDefaultItems } from './field-access-default.ts';
import { FieldOperationItems } from './field-operation.ts';
import { FQN } from './leyyo/namespace.ts';
import { RevocationKindItems } from './revocation-kind.ts';

// The FQNs of the literal lists: their texts are under them (`assets/i18n`).
defineLiteral(FieldOperationItems, FQN.of('FieldOperation'));
defineLiteral(FieldAccessDefaultItems, FQN.of('FieldAccessDefault'));
defineLiteral(RevocationKindItems, FQN.of('RevocationKind'));
defineLiteral(AccessCheckKindItems, FQN.of('AccessCheckKind'));
