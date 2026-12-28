import {
  AUTH_SCHEME,
  DeveloperError,
  GROUPS,
  isolated,
  PERMISSIONS,
  provider,
  ROLES,
  UnauthorizedError,
  type HandlerContext,
} from '@leyyo/core';
import type { FacetQuestion } from './facet-resolution.ts';
import type { PermissionScope } from './permission-evaluation.ts';
import type { PolicySubject } from './policy.ts';
import type { RecordQuestion, RecordSubject } from './record-access.ts';
import { SecurityProvider, type CallerGrants } from './security-provider.ts';

/** The name of the security area's handover to its isolated workers (`isolated.$leyyo`). */
const HANDOVER = 'leyyo.security';

/** The answers of a provider that have a default; the worker gives the default only. */
const DEFAULT_ANSWERS = [
  'hasPermission',
  'denyPermission',
  'hasRole',
  'denyRole',
  'hasGroup',
  'denyGroup',
  'isMachine',
  'facet',
] as const;

/** An answer with a default that a provider may give itself. */
type DefaultAnswer = (typeof DEFAULT_ANSWERS)[number];

/**
 * What the main thread hands the security of an isolated worker: its provider's label, the
 * schemes of a bare `@Authenticate()`, whether the schemes write the groups, and the answers the
 * provider gives itself instead of the defaults.
 */
interface SecurityHandover {
  readonly provider: string;
  readonly defaultSchemes: readonly string[];
  readonly isGroupsFromToken: boolean;
  readonly answers: readonly DefaultAnswer[];
}

/**
 * The security of an isolated worker (common-1683): the provider of the application stays on
 * the main thread with its keys and its IAM, which authenticated the call and loaded its grants
 * before the worker started; only the verified caller crosses (`AUTH_SCHEME`, `AUTH_CLAIMS`,
 * `PERMISSIONS`, `ROLES`, `GROUPS`, never the token). This stand-in answers the decorators of the
 * worker from that caller: `@Authenticate` passes for a caller the main thread verified in one of
 * its schemes, `@LoadPermissions` takes the carried grants, the rules give the default answers on
 * them. An answer the main thread's provider gives itself (a `hasPermission` of its own) cannot
 * be given here, so it is refused rather than answered by the default; so is what needs the
 * provider itself (`loadSubject`, `recordSubject`, `verifyBinding`).
 * @internal
 */
export class CarriedSecurityProvider extends SecurityProvider<undefined> {
  readonly native = undefined;
  private readonly _handover: SecurityHandover;

  /** Created by `carriedSecurity.find` from the main thread's handover. */
  constructor(handover: SecurityHandover) {
    super('carried', undefined, { defaultSchemes: handover.defaultSchemes });
    this._handover = handover;
  }

  /** The label of the main thread's provider, for messages. */
  get mainProvider(): string {
    return this._handover.provider;
  }

  /**
   * `@Authenticate` in the worker: the caller the main thread verified, in one of `names` (none:
   * the main thread's defaults); 401 without one.
   * @throws {UnauthorizedError} when the main thread verified no caller of those schemes.
   */
  authenticateCarried(ctx: HandlerContext, names: readonly string[]): boolean {
    const scheme = ctx.find(AUTH_SCHEME);
    const accepted = names.length === 0 ? this.defaultSchemes : names;
    if (scheme === undefined || !accepted.includes(scheme)) {
      throw new UnauthorizedError({ middleware: 'leyyo.security.Authenticate' });
    }
    return true;
  }

  /**
   *
   */
  override loadPermissions(ctx: HandlerContext): CallerGrants {
    const permissions = ctx.find(PERMISSIONS);
    if (permissions === undefined) {
      throw new DeveloperError(
        'leyyo.security.isolated.grants-not-carried',
        `${ctx.host.name}.${ctx.member} loads the grants of its caller in an isolated worker, but the main thread loaded none`,
        {
          where: `${ctx.host.name}.${ctx.member}`,
          provider: this._handover.provider,
          hint: 'The grants come from the security provider, which stays on the main thread: it loads them before the worker starts for a route whose record says @LoadPermissions (in its chain or for the app). The record of the class does not say so, so leyyo extract was not run after the class changed, or the class is no isolated route.',
          fix: 'Run leyyo extract and start again; for a class that is no route, load the grants on the main thread before calling it.',
        },
      );
    }
    const groups = ctx.find(GROUPS);
    return {
      permissions,
      roles: ctx.find(ROLES) ?? [],
      ...(groups === undefined ? {} : { groups }),
    };
  }

  /**
   *
   */
  override loadSubject(ctx: HandlerContext): PolicySubject {
    throw this._mainOnly('loadSubject', `${ctx.host.name}.${ctx.member}`);
  }

  /**
   *
   */
  override recordSubject(question: RecordQuestion): RecordSubject {
    throw this._mainOnly('recordSubject', question.cls.name);
  }

  /**
   *
   */
  override verifyBinding(ctx: HandlerContext): boolean {
    throw this._mainOnly('verifyBinding', `${ctx.host.name}.${ctx.member}`);
  }

  /**
   *
   */
  override hasPermission(
    action: string,
    resource: string | undefined,
    scope: PermissionScope,
  ): boolean {
    this._requireDefault('hasPermission');
    return super.hasPermission(action, resource, scope);
  }

  /**
   *
   */
  override denyPermission(
    action: string,
    resource: string | undefined,
    scope: PermissionScope,
  ): boolean {
    this._requireDefault('denyPermission');
    return super.denyPermission(action, resource, scope);
  }

  /**
   *
   */
  override hasRole(roles: readonly string[], scope: PermissionScope): boolean {
    this._requireDefault('hasRole');
    return super.hasRole(roles, scope);
  }

  /**
   *
   */
  override denyRole(roles: readonly string[], scope: PermissionScope): boolean {
    this._requireDefault('denyRole');
    return super.denyRole(roles, scope);
  }

  /**
   *
   */
  override hasGroup(groups: readonly string[], scope: PermissionScope): boolean {
    this._requireDefault('hasGroup');
    return super.hasGroup(groups, scope);
  }

  /**
   *
   */
  override denyGroup(groups: readonly string[], scope: PermissionScope): boolean {
    this._requireDefault('denyGroup');
    return super.denyGroup(groups, scope);
  }

  /**
   *
   */
  override isMachine(claims: Readonly<Record<string, unknown>>): boolean {
    this._requireDefault('isMachine');
    return super.isMachine(claims);
  }

  /**
   *
   */
  override facet(question: FacetQuestion): boolean {
    this._requireDefault('facet');
    return super.facet(question);
  }

  /**
   *
   */
  override groupsFromToken(): boolean {
    return this._handover.isGroupsFromToken;
  }

  /** Refuses an answer the main thread's provider gives itself. */
  private _requireDefault(answer: DefaultAnswer): void {
    if (this._handover.answers.includes(answer)) {
      throw new DeveloperError(
        'leyyo.security.isolated.answer-on-main',
        `The security provider ${this._handover.provider} answers ${answer} itself, on the main thread; an isolated worker cannot ask it`,
        {
          answer,
          provider: this._handover.provider,
          hint: 'The provider stays on the main thread; the worker has only the caller it verified. Its own answer cannot be given in the worker, and the default answer could differ from it (a deny that passes), so the worker refuses.',
          fix: `Check ${answer} on the main thread (a controller that is not @Isolated(), calling the heavy work through its handle), or rely on the default answer: drop the override of ${answer} in the provider.`,
        },
      );
    }
  }

  /** What needs the provider itself, which stays on the main thread. */
  private _mainOnly(answer: string, where: string): DeveloperError {
    return new DeveloperError(
      'leyyo.security.isolated.main-thread-only',
      `${where} asks the security provider for ${answer} in an isolated worker; the provider stays on the main thread`,
      {
        answer,
        where,
        provider: this._handover.provider,
        hint: 'An isolated worker gets the verified caller, never the provider, its keys or its IAM; loading a subject, the record rules and the proof of a bound token need them.',
        fix: `Make the check on the main thread (a controller that is not @Isolated(), calling the heavy work through its handle), or leave @Isolated() off.`,
      },
    );
  }
}

/**
 * The security of an isolated worker, from the handover of the main thread.
 * @internal
 */
export interface CarriedSecurity {
  /**
   * The stand-in provider in an isolated worker whose main thread had a security provider;
   * `undefined` on the main thread and in a worker whose main thread had none.
   */
  find(): CarriedSecurityProvider | undefined;
}

class CarriedSecurityImpl implements CarriedSecurity {
  private _carried: CarriedSecurityProvider | undefined;

  constructor() {
    // The main thread hands its workers what their stand-in needs, made at each start.
    isolated.$leyyo.defineHandover(HANDOVER, () => this._handoverOf());
  }

  find(): CarriedSecurityProvider | undefined {
    if (!isolated.isWorker) {
      return undefined;
    }
    if (this._carried === undefined) {
      const handover = isolated.$leyyo.handoverOf(HANDOVER) as SecurityHandover | null | undefined;
      if (handover === undefined || handover === null) {
        return undefined;
      }
      this._carried = new CarriedSecurityProvider(handover);
    }
    return this._carried;
  }

  /** What the worker's stand-in needs of the attached provider; `null` without one. */
  private _handoverOf(): SecurityHandover | null {
    const found = provider.find(SecurityProvider) ?? this.find();
    if (found === undefined) {
      return null;
    }
    // A worker that starts a worker hands on what it was handed.
    if (found instanceof CarriedSecurityProvider) {
      return isolated.$leyyo.handoverOf(HANDOVER) as SecurityHandover;
    }
    return {
      provider: found.label,
      defaultSchemes: [...found.defaultSchemes],
      isGroupsFromToken: found.groupsFromToken(),
      answers: DEFAULT_ANSWERS.filter((a) => found[a] !== SecurityProvider.prototype[a]),
    };
  }
}

/**
 * The security of isolated workers.
 * @internal
 */
export const carriedSecurity: CarriedSecurity = new CarriedSecurityImpl();
