import { BuzzCapabilityError, BuzzTransportError } from "../errors.js";
import { verifyEventSignature } from "../protocol/crypto.js";
import { RELAY_SIGNED_KINDS } from "../protocol/kinds.js";
import type { NostrEvent, PubkeyHex, RelayInfo } from "../protocol/types.js";
import { type CommunityUrls, resolveCommunityHttpUrl } from "./relay-url.js";

export interface RelayInfoCacheOptions {
  readonly urls: CommunityUrls;
  readonly fetch: typeof globalThis.fetch;
  readonly ttlMs?: number;
  readonly nowMs?: () => number;
  readonly userAgent?: string;
}

/** Instance-scoped TTL cache for NIP-11 relay metadata and capability checks. */
export class RelayInfoCache {
  readonly #urls: CommunityUrls;
  readonly #fetch: typeof globalThis.fetch;
  readonly #ttlMs: number;
  readonly #nowMs: () => number;
  readonly #userAgent: string | undefined;
  #cached: { readonly info: RelayInfo; readonly fetchedAtMs: number } | undefined;
  #inflight: Promise<RelayInfo> | undefined;

  constructor(options: RelayInfoCacheOptions) {
    this.#urls = options.urls;
    this.#fetch = options.fetch;
    this.#ttlMs = options.ttlMs ?? 5 * 60_000;
    this.#nowMs = options.nowMs ?? (() => Date.now());
    this.#userAgent = options.userAgent;
  }

  /** Return cached NIP-11 `RelayInfo`, fetching if absent or expired past TTL. */
  async get(options?: { readonly signal?: AbortSignal }): Promise<RelayInfo> {
    if (this.#cached !== undefined && this.#nowMs() - this.#cached.fetchedAtMs < this.#ttlMs) {
      return this.#cached.info;
    }
    return this.refresh(options);
  }

  /** Force a fresh fetch of NIP-11 `GET /info`. */
  async refresh(options?: { readonly signal?: AbortSignal }): Promise<RelayInfo> {
    if (this.#inflight !== undefined && options?.signal === undefined) {
      return this.#inflight;
    }
    const task = this.#fetchInfo(options?.signal).finally(() => {
      if (this.#inflight === task) {
        this.#inflight = undefined;
      }
    });
    if (options?.signal === undefined) {
      this.#inflight = task;
    }
    return task;
  }

  async #fetchInfo(signal?: AbortSignal): Promise<RelayInfo> {
    const url = resolveCommunityHttpUrl(this.#urls, "/info");
    const headers: Record<string, string> = {
      Accept: "application/nostr+json",
    };
    if (this.#userAgent !== undefined) {
      headers["User-Agent"] = this.#userAgent;
    }
    let res = await this.#fetch(url, {
      method: "GET",
      headers,
      ...(signal !== undefined ? { signal } : {}),
    });
    if (res.status === 404) {
      res = await this.#fetch(this.#urls.httpBaseUrl, {
        method: "GET",
        headers,
        ...(signal !== undefined ? { signal } : {}),
      });
    }
    if (!res.ok) {
      throw new BuzzTransportError(`Failed to fetch NIP-11 relay info (HTTP ${res.status})`, {
        status: res.status,
      });
    }
    const info = (await res.json()) as RelayInfo;
    this.#cached = { info, fetchedAtMs: this.#nowMs() };
    return info;
  }

  async hasExtension(
    extension: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<boolean> {
    const info = await this.get(options);
    return info.supported_extensions?.includes(extension) ?? false;
  }

  async requireExtension(
    extension: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<RelayInfo> {
    const info = await this.get(options);
    if (!info.supported_extensions?.includes(extension)) {
      throw new BuzzCapabilityError(extension);
    }
    return info;
  }

  async getRelaySelf(options?: { readonly signal?: AbortSignal }): Promise<PubkeyHex | undefined> {
    const info = await this.get(options);
    return info.self;
  }

  /**
   * Verify event cryptographic signature and, for relay-signed kinds (`39000-39009`, `44100/44101`,
   * `30382`, etc.), confirm `event.pubkey === nip11.self` when advertised.
   */
  async verifyEvent(
    event: NostrEvent,
    options?: { readonly signal?: AbortSignal },
  ): Promise<boolean> {
    if (!verifyEventSignature(event)) return false;
    if (RELAY_SIGNED_KINDS.has(event.kind)) {
      const selfKey = await this.getRelaySelf(options);
      if (selfKey !== undefined && event.pubkey.toLowerCase() !== selfKey.toLowerCase()) {
        return false;
      }
    }
    return true;
  }

  /** Clear cached NIP-11 document. */
  invalidate(): void {
    this.#cached = undefined;
  }
}
