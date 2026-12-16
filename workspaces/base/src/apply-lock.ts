import { DeveloperError, registry } from '@leyyo/core';

/**
 * The rules of `setApply` shared by `permissionLoad` and `subjectLoad`: once, before the lock.
 * @internal
 */
class ApplyLock {
  /** Answers the new apply, or throws when it may not be set. */
  check<F>(decorator: string, owner: string, current: F | undefined, next: F): F {
    if (registry.isLocked) {
      throw new DeveloperError(
        'leyyo.security.load.apply-locked',
        `The apply of @${decorator} is set after the start`,
        {
          decorator,
          hint: 'The apply writes the answer of every call; changing it while calls run would let two calls see the caller written two ways.',
          fix: `Call ${owner}.setApply(...) during the setup, before the application starts.`,
        },
      );
    }
    if (current !== undefined) {
      throw new DeveloperError(
        'leyyo.security.load.apply-set',
        `The apply of @${decorator} is replaced already`,
        {
          decorator,
          hint: 'One apply writes the answer; a second replacement would silently drop the first one.',
          fix: `Replace it once; to add to the default writing, call ${owner}.defaultApply(ctx, ...) inside it.`,
        },
      );
    }
    return next;
  }
}

/** @internal */
export const applyLock = new ApplyLock();
