import { guardSuite } from '@leyyo/test/vitest';

guardSuite(2, '@leyyo/security-jwt', () => import('@leyyo/security-jwt'));
