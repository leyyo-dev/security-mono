import { defineLiteral } from '@leyyo/core';
import { FieldAccessDefaultItems } from './field-access-default.ts';
import { FieldOperationItems } from './field-operation.ts';

// The FQNs of the literal lists: their texts are under them (`assets/i18n`).
defineLiteral(FieldOperationItems, 'leyyo.security.FieldOperation');
defineLiteral(FieldAccessDefaultItems, 'leyyo.security.FieldAccessDefault');
