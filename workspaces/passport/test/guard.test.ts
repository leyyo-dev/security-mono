import { guardSuite } from '@leyyo/test/vitest';

guardSuite(2, '@leyyo/security-passport', () => import('@leyyo/security-passport'));
