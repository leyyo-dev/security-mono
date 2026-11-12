import { packageGuard } from '@leyyo/core';

// Imported first by index.ts: a second copy of the package fails here.
packageGuard.register('@leyyo/security-entity', import.meta.url);
