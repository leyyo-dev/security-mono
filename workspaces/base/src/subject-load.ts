import { token, type HandlerContext } from '@leyyo/core';
import { applyLock } from './apply-lock.ts';
import type { PolicySubject } from './policy.ts';
import { FQN } from './leyyo/namespace.ts';

/** The caller as policies see it, written by `@LoadSubject` (`subjectLoad`). */
export const SUBJECT = token<PolicySubject>(FQN.of('PolicySubject'));

/** Writes the subject `loadSubject` of the security provider answered into the call. */
export type SubjectApply = (ctx: HandlerContext, subject: PolicySubject) => void | Promise<void>;

/**
 * How the subject of `@LoadSubject` reaches the call. `@LoadSubject` stays a check: the
 * provider's `false` answers 403; only the writing of an answer is replaceable. By default the
 * subject goes to `SUBJECT`, which the policies read.
 */
export interface SubjectLoad {
  /** The default writing: the subject to `SUBJECT`. A replaced apply may call it and write more. */
  readonly defaultApply: SubjectApply;
  /**
   * Replaces the writing of the subject, once, before the start ends (the lock of the registry).
   * The policies read `SUBJECT`; a replacement that does not write it (through `defaultApply`)
   * leaves `@Authorize` without a subject.
   * @throws {DeveloperError} `leyyo.security.load.apply-locked` after the lock,
   * `leyyo.security.load.apply-set` when it was replaced already.
   */
  setApply(apply: SubjectApply): void;
  /**
   * Members only leyyo packages use.
   * @internal
   */
  readonly $leyyo: SubjectLoadLeyyo;
  /** Back to the default apply. Only for tests. */
  $testReset(): void;
}

/**
 * The members of `subjectLoad` only leyyo packages use.
 * @internal
 */
export interface SubjectLoadLeyyo {
  /** Writes the subject with the apply in use. */
  apply(ctx: HandlerContext, subject: PolicySubject): Promise<void>;
}

class SubjectLoadImpl implements SubjectLoad {
  readonly defaultApply: SubjectApply = (ctx, subject) => {
    ctx.set(SUBJECT, subject);
  };
  private _apply: SubjectApply | undefined;
  private readonly _leyyo: SubjectLoadLeyyo = {
    apply: (ctx, subject) => this._run(ctx, subject),
  };

  get $leyyo(): SubjectLoadLeyyo {
    return this._leyyo;
  }

  setApply(apply: SubjectApply): void {
    this._apply = applyLock.check('LoadSubject', 'subjectLoad', this._apply, apply);
  }

  $testReset(): void {
    this._apply = undefined;
  }

  private async _run(ctx: HandlerContext, subject: PolicySubject): Promise<void> {
    await (this._apply ?? this.defaultApply)(ctx, subject);
  }
}

/** How the subject of `@LoadSubject` is written into the call. */
export const subjectLoad: SubjectLoad = new SubjectLoadImpl();
