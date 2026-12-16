import { afterEach, describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  asl,
  AUTH_CLAIMS,
  GROUPS,
  Output,
  PERMISSIONS,
  provider,
  registry,
  ROLES,
  token,
  type HandlerContext,
} from '@leyyo/core';
import {
  Authenticate,
  LoadPermissions,
  LoadSubject,
  permissionLoad,
  SUBJECT,
  subjectLoad,
  type PolicySubject,
} from '@leyyo/security';
import { attachSecurity, httpFixture, invokeHandler } from './support.ts';

const { Api, Get } = httpFixture('load-apply-test');

type Raw = Record<string, unknown>;

/** Where the replaced applies of these tests write. */
const TENANT_ROLES = token<readonly string[]>('load-apply-test.TenantRoles');
const SUBJECT_ID = token<string>('load-apply-test.SubjectId');

const authenticate = (ctx: HandlerContext): boolean => {
  ctx.set(AUTH_CLAIMS, { sub: 'u1' });
  return true;
};

@Api()
@Authenticate()
class LoadApi {
  @Get('/grants')
  @LoadPermissions()
  @Output('string')
  grants(): string {
    return [
      asl.find(PERMISSIONS)?.join(',') ?? '-',
      asl.find(ROLES)?.join(',') ?? '-',
      asl.find(GROUPS)?.join(',') ?? '-',
      asl.find(TENANT_ROLES)?.join(',') ?? '-',
    ].join('/');
  }

  @Get('/subject')
  @LoadSubject()
  @Output('string')
  subject(): string {
    const subject = asl.find(SUBJECT) as (PolicySubject & { userId?: string }) | undefined;
    return `${subject?.userId ?? '-'}/${asl.find(SUBJECT_ID) ?? '-'}`;
  }
}

afterEach(() => {
  provider.$testClear('security');
  permissionLoad.$testReset();
  subjectLoad.$testReset();
  if (registry.isLocked) {
    registry.$testUnlock();
  }
});

describe('the apply of the loading checks', () => {
  test('[security-t251] @LoadPermissions writes its grants through a replaced apply, once; false stays 403 and reaches no apply', async () => {
    const applied: unknown[] = [];
    attachSecurity({
      authenticate,
      loadPermissions: (ctx) =>
        (ctx.raw as Raw)['denied'] === true ? false : { permissions: ['r:see'], roles: ['admin'] },
    });
    // The default apply: the lists to their tokens, a list left out written empty.
    testMatch.like(await invokeHandler(LoadApi, 'grants', {}), {
      ok: true,
      body: 'r:see/admin//-',
    });
    permissionLoad.setApply(async (ctx, grants) => {
      applied.push(grants);
      await permissionLoad.defaultApply(ctx, { permissions: grants.permissions ?? [] });
      ctx.set(TENANT_ROLES, grants.roles ?? []);
    });
    testMatch.like(await invokeHandler(LoadApi, 'grants', {}), {
      ok: true,
      body: 'r:see///admin',
    });
    testMatch.like(await invokeHandler(LoadApi, 'grants', { denied: true }), { status: 403 });
    testMatch.same(applied, [{ permissions: ['r:see'], roles: ['admin'] }]);
    assert.throws(
      () => {
        permissionLoad.setApply(() => undefined);
      },
      testMatch.error({
        code: 'leyyo.security.load.apply-set',
        params: { decorator: 'LoadPermissions' },
      }),
    );
    permissionLoad.$testReset();
    testMatch.like(await invokeHandler(LoadApi, 'grants', {}), {
      ok: true,
      body: 'r:see/admin//-',
    });
  });

  test('[security-t252] @LoadSubject writes its subject through a replaced apply, once; false stays 403 and reaches no apply', async () => {
    let calls = 0;
    attachSecurity({
      authenticate,
      loadSubject: (ctx) => ((ctx.raw as Raw)['denied'] === true ? false : { userId: 'ada' }),
    });
    testMatch.like(await invokeHandler(LoadApi, 'subject', {}), { ok: true, body: 'ada/-' });
    subjectLoad.setApply((ctx, subject) => {
      calls++;
      ctx.set(SUBJECT_ID, (subject as { userId: string }).userId);
    });
    // The replacement wrote no SUBJECT: the policies would see no subject.
    testMatch.like(await invokeHandler(LoadApi, 'subject', {}), { ok: true, body: '-/ada' });
    testMatch.like(await invokeHandler(LoadApi, 'subject', { denied: true }), { status: 403 });
    assert.equal(calls, 1);
    assert.throws(
      () => {
        subjectLoad.setApply(() => undefined);
      },
      testMatch.error({
        code: 'leyyo.security.load.apply-set',
        params: { decorator: 'LoadSubject' },
      }),
    );
    subjectLoad.$testReset();
    testMatch.like(await invokeHandler(LoadApi, 'subject', {}), { ok: true, body: 'ada/-' });
  });

  test('[security-t253] an apply is replaced only before the lock', () => {
    registry.lock();
    assert.throws(
      () => {
        permissionLoad.setApply(() => undefined);
      },
      testMatch.error({
        code: 'leyyo.security.load.apply-locked',
        params: { decorator: 'LoadPermissions' },
      }),
    );
    assert.throws(
      () => {
        subjectLoad.setApply(() => undefined);
      },
      testMatch.error({
        code: 'leyyo.security.load.apply-locked',
        params: { decorator: 'LoadSubject' },
      }),
    );
    registry.$testUnlock();
    permissionLoad.setApply(() => undefined);
    subjectLoad.setApply(() => undefined);
  });
});
