import { packageGuard } from '@leyyo/core';

// Imported first by index.ts: a second copy of the package fails here, before it defines its
// errors and config section again.
packageGuard.register('@leyyo/security-passport', import.meta.url);
