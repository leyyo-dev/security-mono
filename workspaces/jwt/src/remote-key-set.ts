import { logger, ServiceUnavailableError } from '@leyyo/core';
import {
  createLocalJWKSet,
  errors,
  type FlattenedJWSInput,
  type JSONWebKeySet,
  type JWSHeaderParameters,
  type JWTVerifyGetKey,
  type LocalJWKSet,
} from 'jose';

/** How a remote key set is kept. */
export interface RemoteKeySetOptions {
  /** Time limit of one fetch. */
  readonly timeoutMs: number;
  /** How long a fetched set is used before it is fetched again. */
  readonly cacheMaxAgeMs: number;
  /**
   * How long, after `cacheMaxAgeMs`, the last good set is still used while fetching it again
   * fails (the identity provider is down); after that a verification fails with 503.
   */
  readonly staleMaxAgeMs: number;
}

/** A token with an unknown `kid` fetches the set again at most this often (a key rotation). */
const COOLDOWN_MS = 30_000;
/** The first wait after a failed fetch; it doubles with every failure in a row. */
const BACKOFF_MS = 1_000;
/** The longest wait after failed fetches. */
const MAX_BACKOFF_MS = 60_000;

const log = () => logger.named('leyyo.security.jwt.RemoteKeySet');

/**
 * The key set of an identity provider, fetched from its URL and kept: the last good set is used
 * while a refresh fails (up to `staleMaxAgeMs` after it expired), failed refreshes back off
 * (1 s doubling up to 60 s), and only one fetch runs at a time; the calls waiting share it. A set
 * that cannot be fetched or read (a status other than 200, no JSON, no key set, a network error,
 * the time limit) is a `ServiceUnavailableError` (503) when no usable set is kept.
 */
export class RemoteKeySet {
  private readonly _url: URL;
  private readonly _options: RemoteKeySetOptions;
  private _local: LocalJWKSet | undefined;
  private _fetchedAt = 0;
  private _failures = 0;
  private _retryAt = 0;
  private _pending: Promise<void> | undefined;

  /** Keeps the key set of `url`. */
  constructor(url: URL, options: RemoteKeySetOptions) {
    this._url = url;
    this._options = options;
  }

  /** The key for a token, as `jwtVerify` of jose asks for it. */
  readonly getKey: JWTVerifyGetKey = (header, token) => this._getKey(header, token);

  private async _getKey(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<CryptoKey> {
    if (this._local === undefined || this._age() >= this._options.cacheMaxAgeMs) {
      await this._refresh();
    }
    try {
      return await this._select(header, token);
    } catch (e) {
      // A new key of a rotation: fetch again, but not more often than the cooldown.
      if (!(e instanceof errors.JWKSNoMatchingKey) || this._age() < COOLDOWN_MS) {
        throw e;
      }
      await this._refresh();
      return this._select(header, token);
    }
  }

  private async _select(header: JWSHeaderParameters, token: FlattenedJWSInput): Promise<CryptoKey> {
    const local = this._local;
    if (local === undefined) {
      throw new ServiceUnavailableError({ reason: 'jwks-unavailable' });
    }
    return local(header, token);
  }

  private _age(): number {
    return Date.now() - this._fetchedAt;
  }

  /** Fetches the set again; keeps the last good one when that fails and it is not too old. */
  private async _refresh(): Promise<void> {
    const isUsable =
      this._local !== undefined &&
      this._age() < this._options.cacheMaxAgeMs + this._options.staleMaxAgeMs;
    if (this._pending === undefined && Date.now() < this._retryAt) {
      if (isUsable) {
        return;
      }
      throw new ServiceUnavailableError({ reason: 'jwks-backoff', jwksUrl: this._url.href });
    }
    try {
      this._pending ??= this._fetch().finally(() => {
        this._pending = undefined;
      });
      await this._pending;
    } catch (e) {
      if (!isUsable) {
        throw e;
      }
      log().warn('key set refresh failed; the last good set is used', {
        jwksUrl: this._url.href,
        ageMs: this._age(),
      });
    }
  }

  private async _fetch(): Promise<void> {
    try {
      const response = await fetch(this._url, {
        headers: { accept: 'application/json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(this._options.timeoutMs),
      });
      if (response.status !== 200) {
        throw new ServiceUnavailableError({
          reason: 'jwks-status',
          status: response.status,
          jwksUrl: this._url.href,
        });
      }
      // No JSON is a SyntaxError, no key set a JWKSInvalid: both mean the set cannot be read.
      this._local = createLocalJWKSet((await response.json()) as JSONWebKeySet);
    } catch (e) {
      this._failures += 1;
      this._retryAt = Date.now() + Math.min(MAX_BACKOFF_MS, BACKOFF_MS * 2 ** (this._failures - 1));
      throw e instanceof ServiceUnavailableError
        ? e
        : ServiceUnavailableError.from(e, { reason: 'jwks-fetch', jwksUrl: this._url.href });
    }
    this._fetchedAt = Date.now();
    this._failures = 0;
    this._retryAt = 0;
  }
}
