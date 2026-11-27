import { Fqn, Output } from '@leyyo/core';
import { Authenticate, DenyPermission } from '@leyyo/security';
import { Api, Get } from './late-http.ts';

/**
 * A controller whose file loads after the start: its deny rule reads grants, but nothing in its
 * chain loads them.
 */
@Fqn('late-test.LateGrantsApi')
@Api()
@Authenticate()
export class LateGrantsApi {
  /** Open to every caller that is not denied. */
  @Get('/late')
  @DenyPermission('late:read')
  @Output('string')
  list(): string {
    return 'late';
  }
}
