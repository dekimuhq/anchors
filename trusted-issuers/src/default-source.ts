/**
 * `makeDefaultTrustedIssuersSource` — production-ready `TrustedIssuersSource`
 * that fetches + verifies an `ar.trusted_issuers.v1` document over HTTP, caches
 * the parsed result in-process, and refreshes in the background after a TTL.
 *
 * Behavior (per Phase B master plan §2.4 + Phase B4 plan):
 *   - Lazy: no fetch on construction. First `lookup()` triggers a background
 *     `refresh()` and returns null immediately. Callers that need a synchronous
 *     warm start should `await source.refresh()` before their first lookup.
 *   - Synchronous `lookup`: `TrustedIssuersSource.lookup` is sync (consumed by
 *     `verifyIssuerKey`); the default source therefore CANNOT block on a fetch
 *     inside `lookup`. Cold-start failure modes surface via `onRefresh`.
 *   - TTL: default 5 min, matching `did-web-resolver`. When `now() - lastAt
 *     > ttlMs` on a subsequent `lookup()`, kicks off a background refresh and
 *     serves the previous (stale-but-verified) result immediately. Background
 *     refresh failures keep serving the last good list.
 *   - The list only moves forward. A fetched list replaces the accepted one
 *     only if its version is not lower (`rollback`), an equal version is the
 *     same document (`fork`), and a higher one links back by `previous_sha256`
 *     (`unlinked`). A gap of more than one version is checked through
 *     `fetchVersion`; without it the gap is accepted and reported as
 *     `unlinkedGap`.
 *   - The accepted list is held in memory, so a new process starts with no
 *     floor unless `highWater` persists it. With a `highWater` store that
 *     cannot be read and nothing in memory, nothing is accepted
 *     (`store_unavailable`).
 *   - `valid_until` past: refresh attempt fires; `onRefresh` receives
 *     `outcome: "stale"`. The accepted list is kept, and `lookup` follows
 *     `TrustedIssuersSourceFromList` on what an expired list returns. A new
 *     process without a `highWater` store refuses an expired fetched list, so it
 *     is stricter than one that accepted it while it was valid.
 *   - Concurrency: only one in-flight refresh at a time. Concurrent triggers
 *     share the same promise.
 *   - `cache.ttlMs: 0` disables caching — every lookup kicks off a background
 *     refresh. (Still serves last good list; lookup remains synchronous.)
 */

import type {
  TrustedIssuerRecord,
  TrustedIssuersLookupOptions,
  TrustedIssuersSource,
} from "@dekimuhq/did-web-resolver";
import { sha256OfCanonical } from "./chain.ts";
import { fetchTrustedIssuers, TrustedIssuersFetchError, TrustedIssuersSchemaError } from "./fetch.ts";
import { parseTrustedIssuerList } from "./schema.ts";
import { TrustedIssuersSourceFromList } from "./source.ts";
import type { TrustedIssuerListV1 } from "./types.ts";
import { verifyTrustedIssuersList, type PublisherPin } from "./verify.ts";

const DEFAULT_TTL_MS = 5 * 60 * 1000;
/** Longest version gap walked through `fetchVersion`. */
const MAX_GAP = 100;
/** Limit on each caller-supplied call, so one that never settles cannot stop refreshes. */
const DEFAULT_CALL_TIMEOUT_MS = 5000;

export type RefreshOutcome =
  | "ok"
  | "stale"
  | "fetch_failed"
  | "schema_invalid"
  | "signature_invalid"
  | "publisher_key_mismatch"
  | "unsupported_publisher_key_alg"
  | "window_invalid"
  | "resolver_failed"
  | "bootstrap_required_but_absent"
  | "rollback"
  | "fork"
  | "unlinked"
  | "store_unavailable";

export interface RefreshEvent {
  ok: boolean;
  durationMs: number;
  outcome: RefreshOutcome;
  /** The `highWater` store failed, or holds something that does not verify. */
  storeError?: string;
  /** Accepted across a version gap whose links were not checked. */
  unlinkedGap?: true;
  /** The list being served is past its `valid_until`, whatever the outcome. */
  expired?: true;
}

/**
 * Persists the last accepted list so a restart cannot be fed an older one. Only
 * as strong as the store: whoever can write it can remove the floor.
 */
export interface HighWaterStore {
  /** The stored list, or null. Its signature is checked again before use. */
  read(): Promise<unknown>;
  /** Store `doc` only if its version is higher than the stored one, atomically. */
  write(doc: TrustedIssuerListV1): Promise<void>;
}

export interface MakeDefaultTrustedIssuersSourceOptions {
  url: string;
  /** Used only without `bootstrap`, and only for the `publisher` DID. */
  resolver?: (iss: string, iss_key: string) => Promise<Uint8Array>;
  /** Pinned publisher key, or several for a rotation overlap. */
  bootstrap?: PublisherPin | readonly PublisherPin[];
  publisher?: string;
  highWater?: HighWaterStore;
  /** The published list with this version. Used to check links across a gap. */
  fetchVersion?: (version: number) => Promise<unknown>;
  /** Limit for `resolver`, `highWater` and `fetchVersion` calls. Default 5 s. */
  callTimeoutMs?: number;
  fetcher?: (url: string, init?: { signal?: AbortSignal }) => Promise<Response>;
  cache?: { ttlMs?: number };
  now?: () => Date;
  onRefresh?: (event: RefreshEvent) => void;
}

export interface DefaultTrustedIssuersSource extends TrustedIssuersSource {
  /** Explicit re-fetch + re-verify. Bypasses TTL. Resolves when complete. */
  refresh(): Promise<void>;
  /** Last refresh state, or null if no refresh has completed yet. */
  lastRefresh(): { at: Date; outcome: RefreshOutcome } | null;
}

export function makeDefaultTrustedIssuersSource(
  opts: MakeDefaultTrustedIssuersSourceOptions,
): DefaultTrustedIssuersSource {
  const now = opts.now ?? (() => new Date());
  const ttlMs = opts.cache?.ttlMs ?? DEFAULT_TTL_MS;
  const pinned = opts.bootstrap !== undefined && [opts.bootstrap].flat().length > 0;
  if (!pinned && (opts.bootstrap !== undefined || !opts.resolver || opts.publisher === undefined)) {
    throw new TypeError("makeDefaultTrustedIssuersSource needs a bootstrap pin, or resolver and publisher");
  }

  function bounded<T>(call: Promise<T>): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const limit = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("timed out")), opts.callTimeoutMs ?? DEFAULT_CALL_TIMEOUT_MS);
    });
    return Promise.race([call, limit]).finally(() => clearTimeout(timer));
  }

  let inner: TrustedIssuersSource | null = null;
  let accepted: TrustedIssuerListV1 | null = null;
  let lastRefreshAt: Date | null = null;
  let lastOutcome: RefreshOutcome | null = null;
  let inFlight: Promise<void> | null = null;
  let everTriggered = false;

  function verify(doc: TrustedIssuerListV1, at: () => Date) {
    return verifyTrustedIssuersList({
      doc,
      ...(opts.resolver !== undefined && {
        resolver: (iss: string, key: string) => bounded(opts.resolver!(iss, key)),
      }),
      ...(opts.bootstrap !== undefined && { bootstrap: opts.bootstrap }),
      ...(opts.publisher !== undefined && { publisher: opts.publisher }),
      now: at,
    });
  }

  function accept(doc: TrustedIssuerListV1): void {
    accepted = doc;
    inner = TrustedIssuersSourceFromList(doc);
  }

  /**
   * Adopt the stored list if it is newer than what this process holds.
   * `version` is what the store holds now, so a flushed or lagging store is
   * written again.
   */
  async function readStore(): Promise<{ version: number; unreadable?: true; storeError?: string }> {
    if (!opts.highWater) return { version: 0 };
    let raw: unknown;
    try {
      raw = await bounded(opts.highWater.read());
    } catch (err) {
      return { version: 0, unreadable: true, storeError: `read failed: ${err instanceof Error ? err.message : String(err)}` };
    }
    if (raw === null || raw === undefined) return { version: 0 };
    const parsed = parseTrustedIssuerList(raw);
    if (parsed.ok) {
      const { version } = parsed.doc;
      if (accepted !== null && version <= accepted.version) return { version };
      // Signature only: an expired list still holds the floor.
      const checked = await verify(parsed.doc, () => new Date(parsed.doc.issued_at));
      if (checked.ok) {
        accept(checked.doc);
        return { version };
      }
    }
    return { version: 0, storeError: "stored list does not verify" };
  }

  /** Whether `doc` may replace the accepted list `prev`. */
  async function successor(
    doc: TrustedIssuerListV1,
    prev: TrustedIssuerListV1 | null,
  ): Promise<"ok" | "unlinked_gap" | "rollback" | "fork" | "unlinked"> {
    if (prev === null) return "ok";
    if (doc.version < prev.version) return "rollback";
    if (doc.version === prev.version) {
      return sha256OfCanonical(doc) === sha256OfCanonical(prev) ? "ok" : "fork";
    }
    const gap = doc.version - prev.version;
    if (gap > 1 && (!opts.fetchVersion || gap > MAX_GAP)) return "unlinked_gap";
    let cur = doc;
    for (let version = doc.version - 1; version >= prev.version; version--) {
      let older: TrustedIssuerListV1 = prev;
      if (version > prev.version) {
        let raw: unknown;
        try {
          raw = await bounded(opts.fetchVersion!(version));
        } catch {
          return "unlinked";
        }
        const parsed = parseTrustedIssuerList(raw);
        if (!parsed.ok || parsed.doc.version !== version) return "unlinked";
        older = parsed.doc;
      }
      if (cur.previous_sha256?.toLowerCase() !== sha256OfCanonical(older)) return "unlinked";
      cur = older;
    }
    return "ok";
  }

  async function doRefresh(): Promise<void> {
    const startMs = now().getTime();
    let outcome: RefreshOutcome;
    let ok = false;
    let unlinkedGap = false;
    let storeError: string | undefined;
    try {
      const store = await readStore();
      storeError = store.storeError;
      if (store.unreadable && accepted === null) {
        outcome = "store_unavailable";
      } else {
        const doc = await fetchTrustedIssuers({
          url: opts.url,
          ...(opts.fetcher !== undefined && { fetcher: opts.fetcher }),
        });
        const result = await verify(doc, now);
        if (result.ok) {
          const link = await successor(result.doc, accepted);
          if (link === "ok" || link === "unlinked_gap") {
            accept(result.doc);
            outcome = "ok";
            ok = true;
            unlinkedGap = link === "unlinked_gap";
            if (opts.highWater && !store.unreadable && result.doc.version > store.version) {
              try {
                await bounded(opts.highWater.write(result.doc));
              } catch (err) {
                storeError = `write failed: ${err instanceof Error ? err.message : String(err)}`;
              }
            }
          } else {
            outcome = link;
          }
        } else if (result.outcome === "window_invalid") {
          outcome = "stale";
        } else {
          outcome = result.outcome;
        }
      }
    } catch (err) {
      if (err instanceof TrustedIssuersFetchError) {
        outcome = "fetch_failed";
      } else if (err instanceof TrustedIssuersSchemaError) {
        outcome = "schema_invalid";
      } else {
        outcome = "fetch_failed";
      }
    }
    const endMs = now().getTime();
    lastRefreshAt = new Date(endMs);
    lastOutcome = outcome;
    opts.onRefresh?.({
      ok,
      durationMs: endMs - startMs,
      outcome,
      ...(storeError !== undefined && { storeError }),
      ...(unlinkedGap && { unlinkedGap: true as const }),
      ...(accepted !== null && Date.parse(accepted.valid_until) < endMs && { expired: true as const }),
    });
  }

  function refresh(): Promise<void> {
    if (inFlight) return inFlight;
    inFlight = doRefresh().finally(() => {
      inFlight = null;
    });
    return inFlight;
  }

  function shouldRefresh(): boolean {
    if (lastRefreshAt === null) return true;
    if (ttlMs === 0) return true;
    return now().getTime() - lastRefreshAt.getTime() > ttlMs;
  }

  return {
    lookup(
      iss: string,
      lookupNow: Date,
      options?: TrustedIssuersLookupOptions,
    ): TrustedIssuerRecord | null {
      const needsRefresh = !everTriggered || shouldRefresh();
      if (needsRefresh) {
        everTriggered = true;
        void refresh();
      }
      if (inner === null) return null;
      return inner.lookup(iss, lookupNow, options);
    },
    refresh,
    lastRefresh(): { at: Date; outcome: RefreshOutcome } | null {
      if (lastRefreshAt === null || lastOutcome === null) return null;
      return { at: lastRefreshAt, outcome: lastOutcome };
    },
  };
}
