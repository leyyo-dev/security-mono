import {
  BaseError,
  config,
  hub,
  logger,
  MultipleError,
  provider,
  revocationSignal,
  systemInfo,
  testResets,
} from '@leyyo/core';
import { accessDeclaration } from './access-catalog.ts';
import { SecurityConfig } from './config/security.config.ts';
import { FQN } from './leyyo/namespace.ts';
import { RevocationKindItems, type RevocationKind } from './revocation-kind.ts';
import { SecurityProvider } from './security-provider.ts';

/**
 * A revocation, sent down by the central application on `security.revoked` (`docs/hooks.md` of
 * leyyo/common-mono): every pod refuses the session or the token, or drops the grants of the user.
 */
export interface SecurityRevocation {
  /** The service; every service without it. */
  readonly service?: string;
  readonly kind: RevocationKind;
  /** The `sid` of the session, the `jti` of the token, or the id of the user (`grants`). */
  readonly id: string;
  /**
   * The end of the last token it can touch (its `exp`), ISO 8601; needed for a session and a token.
   * The pod forgets the revocation some minutes after it, since the tokens are refused by
   * themselves from then on.
   * @see ISO 8601
   */
  readonly until?: string;
  /** Why, in a few words; it goes into the log. */
  readonly reason?: string;
  /** Who sent it. */
  readonly by?: string;
}

/** Hears a revocation this pod applied. */
export type RevocationListener = (revocation: SecurityRevocation) => void | Promise<void>;

/**
 * The revocations of the central application, held in the memory of every pod and taken again when
 * a pod starts. The `jwt` scheme asks them besides `isSessionRevoked` and `isTokenRevoked`.
 */
export interface Revocations {
  /** Whether the session (`sid`) or the token (`jti`) was revoked. */
  isRevoked(kind: Exclude<RevocationKind, 'grants'>, id: string): boolean;
  /**
   * Adds a listener, called on every pod after a revocation was applied (to close what the session
   * has open; the connections of `@leyyo/websocket` close by themselves); a revocation may come
   * more than once.
   * @returns A function that removes it.
   */
  onRevoked(listener: RevocationListener): () => void;
  /** Applies a revocation as the hub does. Only for tests. */
  $testApply(revocation: SecurityRevocation): Promise<void>;
  /** Forgets the revocations and the listeners. Only for tests. */
  $testReset(): void;
}

const log = logger.named(FQN.of('Revocations'));

/** The most revocations a pod keeps of a kind. */
const MAX_KEPT = 100_000;

/** The longest id taken; a longer one is no `sid` or `jti` of an identity provider. */
const MAX_ID_LENGTH = 512;

/** Kept this much past `until`: clocks differ, and the `jwt` scheme tolerates some of it. */
const EXTRA_MS = 5 * 60_000;

/** How often the ended ones are dropped, at most. */
const SWEEP_MS = 60_000;

const TEXTS = ['service', 'until', 'reason', 'by'] as const;

/** The ids of one kind, each with the time it is forgotten. */
class RevokedIds {
  private readonly _ends = new Map<string, number>();
  private _sweptAt = 0;

  constructor(private readonly _kind: RevocationKind) {}

  has(id: string): boolean {
    const end = this._ends.get(id);
    return end !== undefined && end > Date.now();
  }

  add(id: string, end: number): void {
    const now = Date.now();
    // The later end wins: a second revocation never shortens the first.
    this._ends.set(id, Math.max(end, this._ends.get(id) ?? 0));
    if (now - this._sweptAt > SWEEP_MS || this._ends.size > MAX_KEPT) {
      this._sweep(now);
    }
  }

  clear(): void {
    this._ends.clear();
    this._sweptAt = 0;
  }

  private _sweep(now: number): void {
    this._sweptAt = now;
    for (const [id, end] of this._ends) {
      if (end <= now) {
        this._ends.delete(id);
      }
    }
    if (this._ends.size <= MAX_KEPT) {
      return;
    }
    // Those that end soonest go, a tenth at once, so a long list is not sorted for each of its items.
    const soonest = [...this._ends].sort((a, b) => a[1] - b[1]);
    const dropped = this._ends.size - Math.floor(MAX_KEPT * 0.9);
    for (const [id] of soonest.slice(0, dropped)) {
      this._ends.delete(id);
    }
    log.error('revocations are at their limit; those that end soonest are dropped', undefined, {
      kind: this._kind,
      dropped,
      maxKept: MAX_KEPT,
      hint: 'A dropped session or token is accepted again until it expires.',
      fix: 'Shorten the life of the access tokens, or answer isSessionRevoked and isTokenRevoked from a shared store.',
    });
  }
}

class RevocationsImpl implements Revocations {
  private readonly _ids = {
    session: new RevokedIds('session'),
    token: new RevokedIds('token'),
  } as const;
  private readonly _listeners = new Set<RevocationListener>();

  isRevoked(kind: Exclude<RevocationKind, 'grants'>, id: string): boolean {
    return this._ids[kind].has(id);
  }

  onRevoked(listener: RevocationListener): () => void {
    this._listeners.add(listener);
    return () => {
      this._listeners.delete(listener);
    };
  }

  /**
   * Applies a revocation of the hub; one of the state at start (`isKnown`) is not logged by itself.
   * @returns Whether it was one for this service.
   */
  async apply(data: unknown, isKnown = false): Promise<boolean> {
    const revocation = this._revocationOf(data);
    if (revocation === undefined) {
      // An error, not a warning: what it meant to revoke stays accepted.
      log.error('a revocation of the hub with a wrong shape is skipped', undefined, {
        fix: 'Send { kind, id, until }: kind is session, token or grants; until (ISO 8601) is needed for a session and a token.',
      });
      return false;
    }
    const { service, kind, id, until, reason, by } = revocation;
    if (service !== undefined && service !== systemInfo.serviceName) {
      return false;
    }
    const errors: unknown[] = [];
    if (kind === 'grants') {
      await this._collect(errors, () => provider.find(SecurityProvider)?.dropGrants(id));
    } else {
      this._ids[kind].add(id, Date.parse(until ?? '') + EXTRA_MS);
      // Refused first, then told: a client whose connection closes does not get in again.
      revocationSignal.report({ kind, id });
    }
    if (!isKnown) {
      log.info('a revocation of the hub is applied', {
        kind,
        ...(until === undefined ? {} : { until }),
        ...(reason === undefined ? {} : { reason }),
        ...(by === undefined ? {} : { by }),
      });
    }
    for (const listener of [...this._listeners]) {
      await this._collect(errors, () => listener(revocation));
    }
    if (errors.length > 0) {
      throw MultipleError.of(errors);
    }
    return true;
  }

  /**
   * Takes the revocations that hold when the pod starts. They are added to those heard meanwhile,
   * never put in their place: the channel is listened to first.
   */
  async applyAll(answer: unknown): Promise<void> {
    const revocations = (answer as { revocations?: unknown } | null | undefined)?.revocations;
    if (!Array.isArray(revocations)) {
      log.error('the revocations of the hub have a wrong shape; none is taken at start');
      return;
    }
    let count = 0;
    for (const revocation of revocations) {
      try {
        count += (await this.apply(revocation, true)) ? 1 : 0;
      } catch (e) {
        // The next ones are applied whatever became of this one.
        log.error('a revocation could not be applied whole', BaseError.cast(e));
      }
    }
    log.info('the revocations of the hub are taken', { count });
  }

  async $testApply(revocation: SecurityRevocation): Promise<void> {
    await this.apply(revocation);
  }

  $testReset(): void {
    this._ids.session.clear();
    this._ids.token.clear();
    this._listeners.clear();
  }

  private async _collect(errors: unknown[], work: () => unknown): Promise<void> {
    try {
      await work();
    } catch (e) {
      errors.push(e);
    }
  }

  /** The revocation, when it has the shape of one; `undefined` otherwise (it comes from outside). */
  private _revocationOf(data: unknown): SecurityRevocation | undefined {
    if (typeof data !== 'object' || data === null) {
      return undefined;
    }
    const value = data as Readonly<Record<string, unknown>>;
    const { kind, id, until } = value;
    const isEndGiven = typeof until === 'string' && !Number.isNaN(Date.parse(until));
    return (RevocationKindItems as readonly unknown[]).includes(kind) &&
      typeof id === 'string' &&
      id !== '' &&
      id.length <= MAX_ID_LENGTH &&
      TEXTS.every((f) => value[f] === undefined || typeof value[f] === 'string') &&
      (kind === 'grants' || isEndGiven)
      ? (value as unknown as SecurityRevocation)
      : undefined;
  }
}

const revocationsImpl = new RevocationsImpl();

/** The revocations of the central application: `revocations.isRevoked('session', sid)`. */
export const revocations: Revocations = revocationsImpl;

const isOn = (): boolean => config.isLoaded && config.get(SecurityConfig).canRevokeFromHub;

// The area of security on the hub. Up goes what the service checks (`accessCatalog`); down come the
// revocations: every pod hears each of them (`broadcast`), and takes
// those that hold at start, so a restart forgets none.
hub.area({
  name: 'security',
  declare: accessDeclaration,
  channels: [
    {
      channel: 'security.revoked',
      mode: 'broadcast',
      isOn,
      apply: async (data) => {
        await revocationsImpl.apply(data);
      },
    },
  ],
  resync: {
    channel: 'security.revocations',
    isOn,
    request: () => ({
      ...(systemInfo.serviceName === undefined ? {} : { service: systemInfo.serviceName }),
    }),
    apply: (answer) => revocationsImpl.applyAll(answer),
  },
});

// Back to the start in a test: testResets.$testRun() of @leyyo/core.
testResets.register('leyyo.security.revocations', () => {
  revocations.$testReset();
});
