import {
  asl,
  AUTH_CLAIMS,
  AUTH_SCHEME,
  AUTH_TOKEN,
  Fqn,
  Isolated,
  isolated,
  permissionCheck,
} from '@leyyo/core';
import '@leyyo/security';

/** What an isolated worker sees of the caller the main thread verified. */
@Isolated()
@Fqn('security-test.CarriedCaller')
export class CarriedCaller {
  /** The carried caller and the answers of `permissionCheck` on it. */
  seen(): {
    isWorker: boolean;
    scheme: string | undefined;
    claims: unknown;
    hasToken: boolean;
    canRead: boolean;
    canDelete: boolean;
  } {
    return {
      isWorker: isolated.isWorker,
      scheme: asl.find(AUTH_SCHEME),
      claims: asl.find(AUTH_CLAIMS),
      hasToken: asl.find(AUTH_TOKEN) !== undefined,
      canRead: permissionCheck.has('read', 'report'),
      canDelete: permissionCheck.has('delete', 'report'),
    };
  }
}
