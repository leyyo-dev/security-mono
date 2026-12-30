import { guardSuite } from '@leyyo/test/vitest';

guardSuite(2, '@leyyo/security-audit', () => import('@leyyo/security-audit'));
