import { guardSuite } from '@leyyo/test/vitest';

guardSuite(2, '@leyyo/security-basic', () => import('@leyyo/security-basic'));
