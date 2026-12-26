import {
  BuzzAuthError,
  BuzzDeliveryUnknownError,
  BuzzNotConnectedError,
  BuzzPermissionError,
  BuzzRejectedError,
  BuzzTransportError,
  parseRejectionMessage,
} from "../errors.js";
import { buildNip42AuthEvent } from "../protocol/builders/domain.js";
import { randomUuid } from "../protocol/crypto.js";
import type { ParsedAuthTag } from "../protocol/nip-oa.js";
import type {
  BuzzSubscription,
  NostrEvent,
  NostrFilter,
  PublishOutcome,
} from "../protocol/types.js";
import type { BuzzSigner, FederatedIdentityProvider } from "../signers/types.js";
import type { RelayInfoCache } from "./nip11.js";
import type { CommunityUrls } from "./relay-url.js";

export type WsConnectionState = "idle" | "connecting" | "connected" | "reconnecting" | "closed";

export interface WsReconnectOptions {
  readonly enabled?: boolean;
  readonly initialBackoffMs?: number;
  readonly maxBackoffMs?: number;
}

export interface BuzzWsTransportOptions {
  readonly urls: CommunityUrls;
  readonly signer: BuzzSigner;
  readonly info: RelayInfoCache;
  readonly authTag?: ParsedAuthTag;
  readonly federatedIdentity?: FederatedIdentityProvider;
  readonly WebSocket?: typeof globalThis.WebSocket;
  readonly authTimeoutMs?: number;
  readonly publishTimeoutMs?: number;
  readonly verifySignatures: boolean;
  readonly nowSec: () => number;
  readonly reconnect?: WsReconnectOptions;
  readonly onStateChange?: (state: WsConnectionState) => void;
}

interface PendingOk {
  readonly resolve: (ok: { readonly accepted: boolean; readonly message: string }) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
}

interface ActiveSub {
  readonly id: string;
  readonly filters: readonly NostrFilter[];
  readonly onEvent: (ev: NostrEvent) => void;
  readonly onEose: () => void;
  readonly onClosed: (reason: string) => void;
  readonly onError: (err: Error) => void;
  maxCreatedAt: number;
  readonly seenIds: Set<string>;
}

class AsyncQueue<T> implements AsyncIterable<T> {
  readonly #buffer: T[] = [];
  readonly #waiters: Array<{
    resolve: (result: IteratorResult<T>) => void;
    reject: (err: Error) => void;
  }> = [];
  #closed: boolean = false;
  #error: Error | undefined;

  push(item: T): void {
    if (this.#closed) return;
    const waiter = this.#waiters.shift();
    if (waiter !== undefined) {
      waiter.resolve({ value: item, done: false });
    } else {
      this.#buffer.push(item);
    }
  }

  close(err?: Error): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#error = err;
    for (;;) {
      const waiter = this.#waiters.shift();
      if (waiter === undefined) break;
      if (err !== undefined) waiter.reject(err);
      else waiter.resolve({ value: undefined as never, done: true });
    }
  }

  [Symbol.asyncIterator](): AsyncIterator<T> {
    return {
      next: (): Promise<IteratorResult<T>> => {
        if (this.#buffer.length > 0) {
          const item = this.#buffer.shift() as T;
          return Promise.resolve({ value: item, done: false });
        }
        if (this.#closed) {
          if (this.#error !== undefined) {
            const err = this.#error;
            this.#error = undefined;
            return Promise.reject(err);
          }
          return Promise.resolve({ value: undefined as never, done: true });
        }
        return new Promise((resolve, reject) => {
          this.#waiters.push({ resolve, reject });
        });
      },
      return: (): Promise<IteratorResult<T>> => {
        this.close();
        return Promise.resolve({ value: undefined as never, done: true });
      },
    };
  }
}

/**
 * NIP-42 authenticated WebSocket transport with subscription multiplexing,
 * `AsyncIterable` + `AsyncDisposable` subscriptions, and automatic reconnect gap recovery.
 */
export class BuzzWsTransport {
  readonly #opts: BuzzWsTransportOptions;
  readonly #authTimeoutMs: number;
  readonly #publishTimeoutMs: number;
  readonly #reconnectEnabled: boolean;
  readonly #initialBackoffMs: number;
  readonly #maxBackoffMs: number;

  #state: WsConnectionState = "idle";
  #ws: WebSocket | undefined;
  #pendingOks: Map<string, PendingOk> = new Map();
  #subs: Map<string, ActiveSub> = new Map();
  #connectPromise: Promise<void> | undefined;
  #reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  #reconnectAttempt: number = 0;

  constructor(options: BuzzWsTransportOptions) {
    this.#opts = options;
    this.#authTimeoutMs = options.authTimeoutMs ?? 20_000;
    this.#publishTimeoutMs = options.publishTimeoutMs ?? 30_000;
    this.#reconnectEnabled = options.reconnect?.enabled ?? true;
    this.#initialBackoffMs = options.reconnect?.initialBackoffMs ?? 500;
    this.#maxBackoffMs = options.reconnect?.maxBackoffMs ?? 30_000;
  }

  get state(): WsConnectionState {
    return this.#state;
  }

  #setState(next: WsConnectionState): void {
    if (this.#state === next) return;
    this.#state = next;
    this.#opts.onStateChange?.(next);
  }

  /** Open the WebSocket connection and complete proactive NIP-42 authentication. */
  async connect(options?: { readonly signal?: AbortSignal }): Promise<void> {
    if (this.#state === "connected") return;
    if (this.#connectPromise !== undefined) return this.#connectPromise;

    this.#setState(this.#state === "reconnecting" ? "reconnecting" : "connecting");
    const task = this.#openAndAuthenticate(options?.signal).finally(() => {
      if (this.#connectPromise === task) this.#connectPromise = undefined;
    });
    this.#connectPromise = task;
    return task;
  }

  async #openAndAuthenticate(signal?: AbortSignal): Promise<void> {
    const WsCtor = this.#opts.WebSocket ?? globalThis.WebSocket;
    if (!WsCtor) {
      throw new BuzzTransportError("WebSocket constructor is not available in this runtime", {
        retryable: false,
      });
    }

    const extraHeaders: Record<string, string> = {};
    if (this.#opts.federatedIdentity !== undefined) {
      const assertion = await this.#opts.federatedIdentity.getAssertion(
        this.#opts.urls.httpBaseUrl,
        signal !== undefined ? { signal } : undefined,
      );
      if (assertion) {
        extraHeaders["Nostr-Federated-Identity"] = `Bearer ${assertion}`;
      }
    }

    // Pass headers if the WebSocket implementation supports an options argument (Node/ws/Bun)
    const ws =
      Object.keys(extraHeaders).length > 0
        ? new (
            WsCtor as unknown as new (
              url: string,
              opts?: { headers?: Record<string, string> },
            ) => WebSocket
          )(this.#opts.urls.wsUrl, { headers: extraHeaders })
        : new WsCtor(this.#opts.urls.wsUrl);

    this.#ws = ws;

    await new Promise<void>((resolve, reject) => {
      let settled = false;
      let authEventId: string | undefined;

      const finish = (err?: Error): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        if (err !== undefined) {
          try {
            ws.close();
          } catch {
            // ignore
          }
          if (this.#ws === ws) this.#ws = undefined;
          reject(err);
        } else {
          resolve();
        }
      };

      const onAbort = (): void => {
        finish(new BuzzTransportError("WebSocket connect aborted", { retryable: false }));
      };
      signal?.addEventListener("abort", onAbort, { once: true });

      const timer = setTimeout(() => {
        finish(new BuzzAuthError(`NIP-42 authentication timed out after ${this.#authTimeoutMs}ms`));
      }, this.#authTimeoutMs);

      const handleAuthMessage = async (rawData: unknown): Promise<void> => {
        let parsed: unknown;
        try {
          parsed = JSON.parse(String(rawData));
        } catch {
          return;
        }
        if (!Array.isArray(parsed)) return;
        const type = parsed[0];
        if (type === "AUTH" && typeof parsed[1] === "string") {
          const challenge = parsed[1];
          try {
            const template = buildNip42AuthEvent({
              relayUrl: this.#opts.urls.wsUrl,
              challenge,
              ...(this.#opts.authTag !== undefined ? { authTag: this.#opts.authTag.tag } : {}),
              createdAt: this.#opts.nowSec(),
            });
            const signed = await this.#opts.signer.signEvent(template);
            if (settled) return;
            authEventId = signed.id;
            ws.send(JSON.stringify(["AUTH", signed]));
          } catch (err) {
            finish(
              err instanceof Error
                ? new BuzzAuthError(`NIP-42 signing failed: ${err.message}`, { cause: err })
                : new BuzzAuthError("NIP-42 signing failed"),
            );
          }
        } else if (type === "OK" && authEventId !== undefined && parsed[1] === authEventId) {
          if (parsed[2] === true) {
            finish();
          } else {
            const reason = typeof parsed[3] === "string" ? parsed[3] : "NIP-42 auth rejected";
            finish(new BuzzAuthError(reason));
          }
        }
      };

      ws.addEventListener("message", (ev) => {
        if (!settled) {
          void handleAuthMessage(ev.data);
        } else {
          void this.#handleMessage(ev.data);
        }
      });

      ws.addEventListener("error", () => {
        if (!settled) {
          finish(new BuzzTransportError(`WebSocket error connecting to ${this.#opts.urls.wsUrl}`));
        }
      });

      ws.addEventListener("close", (ev) => {
        if (!settled) {
          finish(
            new BuzzTransportError(`WebSocket closed during authentication (code ${ev.code})`),
          );
        } else {
          this.#handleDisconnect(ws);
        }
      });
    });

    this.#reconnectAttempt = 0;
    this.#setState("connected");
    this.#resubscribeAll();
  }

  #resubscribeAll(): void {
    const ws = this.#ws;
    if (!ws || this.#state !== "connected") return;
    for (const sub of this.#subs.values()) {
      const recoveryFilters =
        sub.maxCreatedAt > 0
          ? sub.filters.map((f) => ({
              ...f,
              since: Math.max(f.since ?? 0, sub.maxCreatedAt),
            }))
          : sub.filters;
      ws.send(JSON.stringify(["REQ", sub.id, ...recoveryFilters]));
    }
  }

  #handleDisconnect(ws: WebSocket): void {
    if (this.#ws !== ws) return;
    this.#ws = undefined;

    for (const [id, pending] of this.#pendingOks) {
      clearTimeout(pending.timer);
      pending.reject(new BuzzTransportError(`WebSocket disconnected while awaiting OK for ${id}`));
    }
    this.#pendingOks.clear();

    if (this.#state === "closed") return;

    if (this.#reconnectEnabled && this.#subs.size > 0) {
      this.#setState("reconnecting");
      const base = Math.min(
        this.#initialBackoffMs * 2 ** this.#reconnectAttempt,
        this.#maxBackoffMs,
      );
      const delay = Math.floor(base * (0.5 + Math.random() * 0.5));
      this.#reconnectAttempt += 1;
      this.#reconnectTimer = setTimeout(() => {
        this.#reconnectTimer = undefined;
        if (this.#state !== "reconnecting") return;
        this.connect().catch(() => {
          // Will schedule next reconnect via close handler or retry
          if (this.#state === "reconnecting") {
            this.#scheduleRetry();
          }
        });
      }, delay);
    } else {
      this.#setState("idle");
    }
  }

  #scheduleRetry(): void {
    if (this.#state !== "reconnecting" || this.#reconnectTimer !== undefined) return;
    const base = Math.min(this.#initialBackoffMs * 2 ** this.#reconnectAttempt, this.#maxBackoffMs);
    const delay = Math.floor(base * (0.5 + Math.random() * 0.5));
    this.#reconnectAttempt += 1;
    this.#reconnectTimer = setTimeout(() => {
      this.#reconnectTimer = undefined;
      if (this.#state !== "reconnecting") return;
      this.connect().catch(() => {
        if (this.#state === "reconnecting") this.#scheduleRetry();
      });
    }, delay);
  }

  async #handleMessage(rawData: unknown): Promise<void> {
    let parsed: unknown;
    try {
      parsed = JSON.parse(String(rawData));
    } catch {
      return;
    }
    if (!Array.isArray(parsed)) return;
    const type = parsed[0];

    if (type === "OK" && typeof parsed[1] === "string") {
      const pending = this.#pendingOks.get(parsed[1]);
      if (pending !== undefined) {
        this.#pendingOks.delete(parsed[1]);
        clearTimeout(pending.timer);
        pending.resolve({
          accepted: parsed[2] === true,
          message: typeof parsed[3] === "string" ? parsed[3] : "",
        });
      }
      return;
    }

    if (
      type === "EVENT" &&
      typeof parsed[1] === "string" &&
      typeof parsed[2] === "object" &&
      parsed[2] !== null
    ) {
      const sub = this.#subs.get(parsed[1]);
      if (sub === undefined) return;
      const event = parsed[2] as NostrEvent;
      if (sub.seenIds.has(event.id)) return;
      if (this.#opts.verifySignatures) {
        const ok = await this.#opts.info.verifyEvent(event);
        if (!ok) return;
      }
      sub.seenIds.add(event.id);
      if (sub.seenIds.size > 10_000) {
        const first = sub.seenIds.values().next().value;
        if (first !== undefined) sub.seenIds.delete(first);
      }
      if (event.created_at > sub.maxCreatedAt) {
        sub.maxCreatedAt = event.created_at;
      }
      sub.onEvent(event);
      return;
    }

    if (type === "EOSE" && typeof parsed[1] === "string") {
      const sub = this.#subs.get(parsed[1]);
      sub?.onEose();
      return;
    }

    if (type === "CLOSED" && typeof parsed[1] === "string") {
      const sub = this.#subs.get(parsed[1]);
      if (sub !== undefined) {
        this.#subs.delete(parsed[1]);
        sub.onClosed(typeof parsed[2] === "string" ? parsed[2] : "closed by relay");
      }
    }
  }

  /** Publish a signed event over the active WebSocket connection and await its `OK`. */
  async publishSigned(
    event: NostrEvent,
    options?: { readonly throwOnReject?: boolean; readonly signal?: AbortSignal },
  ): Promise<PublishOutcome> {
    if (this.#state !== "connected" || !this.#ws) {
      throw new BuzzNotConnectedError();
    }
    const ws = this.#ws;
    let ok: { readonly accepted: boolean; readonly message: string };
    try {
      ok = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.#pendingOks.delete(event.id);
          reject(new Error(`Timed out waiting for WS OK (${this.#publishTimeoutMs}ms)`));
        }, this.#publishTimeoutMs);
        const onAbort = (): void => {
          clearTimeout(timer);
          this.#pendingOks.delete(event.id);
          reject(new Error("Aborted while awaiting WS OK"));
        };
        options?.signal?.addEventListener("abort", onAbort, { once: true });
        this.#pendingOks.set(event.id, {
          resolve: (res) => {
            options?.signal?.removeEventListener("abort", onAbort);
            resolve(res);
          },
          reject: (err) => {
            options?.signal?.removeEventListener("abort", onAbort);
            reject(err);
          },
          timer,
        });
        ws.send(JSON.stringify(["EVENT", event]));
      });
    } catch (err) {
      throw new BuzzDeliveryUnknownError(
        `WS publish outcome unknown for event ${event.id}: ${err instanceof Error ? err.message : String(err)}`,
        { event, cause: err },
      );
    }

    if (ok.accepted) {
      const isDuplicate = ok.message.toLowerCase().startsWith("duplicate:");
      return {
        status: isDuplicate ? "duplicate" : "accepted",
        eventId: event.id,
        event,
        message: ok.message,
      };
    }

    const { prefix, reason } = parseRejectionMessage(ok.message);
    if (prefix === "duplicate") {
      return { status: "duplicate", eventId: event.id, event, message: ok.message };
    }
    if (options?.throwOnReject === false) {
      return { status: "rejected", eventId: event.id, event, prefix, reason, message: ok.message };
    }
    if (prefix === "restricted") {
      throw new BuzzPermissionError(ok.message, { eventId: event.id });
    }
    if (prefix === "auth-required") {
      throw new BuzzAuthError(ok.message);
    }
    throw new BuzzRejectedError(ok.message, { eventId: event.id, prefix, reason });
  }

  /** Open a multiplexed real-time subscription over the connected WebSocket. */
  subscribe<T>(
    filters: readonly NostrFilter[],
    mapItem: (event: NostrEvent) => T | undefined,
  ): BuzzSubscription<T> {
    if (this.#state !== "connected" || !this.#ws) {
      throw new BuzzNotConnectedError();
    }
    const id = `sub-${randomUuid().slice(0, 12)}`;
    const queue = new AsyncQueue<T>();
    const itemListeners = new Set<(item: T) => void>();
    const eoseListeners = new Set<() => void>();
    const closedListeners = new Set<(reason: string) => void>();
    const errorListeners = new Set<(error: Error) => void>();
    let active = true;
    let resolveReady: (() => void) | undefined;
    const ready = new Promise<void>((resolve) => {
      resolveReady = resolve;
    });

    const subRecord: ActiveSub = {
      id,
      filters,
      maxCreatedAt: 0,
      seenIds: new Set<string>(),
      onEvent: (event) => {
        const mapped = mapItem(event);
        if (mapped === undefined) return;
        queue.push(mapped);
        for (const fn of itemListeners) fn(mapped);
      },
      onEose: () => {
        resolveReady?.();
        resolveReady = undefined;
        for (const fn of eoseListeners) fn();
      },
      onClosed: (reason) => {
        active = false;
        resolveReady?.();
        resolveReady = undefined;
        queue.close();
        for (const fn of closedListeners) fn(reason);
      },
      onError: (err) => {
        for (const fn of errorListeners) fn(err);
      },
    };

    this.#subs.set(id, subRecord);
    this.#ws.send(JSON.stringify(["REQ", id, ...filters]));

    const close = async (): Promise<void> => {
      if (!active) return;
      active = false;
      this.#subs.delete(id);
      resolveReady?.();
      resolveReady = undefined;
      queue.close();
      if (this.#ws && this.#state === "connected") {
        try {
          this.#ws.send(JSON.stringify(["CLOSE", id]));
        } catch {
          // ignore
        }
      }
    };

    return {
      id,
      get active(): boolean {
        return active;
      },
      ready,
      on(
        event: "item" | "eose" | "closed" | "error",
        listener: (...args: never[]) => void,
      ): () => void {
        if (event === "item") {
          const fn = listener as (item: T) => void;
          itemListeners.add(fn);
          return () => itemListeners.delete(fn);
        }
        if (event === "eose") {
          const fn = listener as () => void;
          eoseListeners.add(fn);
          return () => eoseListeners.delete(fn);
        }
        if (event === "closed") {
          const fn = listener as (reason: string) => void;
          closedListeners.add(fn);
          return () => closedListeners.delete(fn);
        }
        const fn = listener as (err: Error) => void;
        errorListeners.add(fn);
        return () => errorListeners.delete(fn);
      },
      close,
      [Symbol.asyncIterator](): AsyncIterator<T> {
        return queue[Symbol.asyncIterator]();
      },
      async [Symbol.asyncDispose](): Promise<void> {
        await close();
      },
    };
  }

  /** Close the WebSocket connection cleanly and terminate all active subscriptions. */
  async close(): Promise<void> {
    this.#setState("closed");
    if (this.#reconnectTimer !== undefined) {
      clearTimeout(this.#reconnectTimer);
      this.#reconnectTimer = undefined;
    }
    for (const sub of this.#subs.values()) {
      sub.onClosed("client closed");
    }
    this.#subs.clear();
    for (const [id, pending] of this.#pendingOks) {
      clearTimeout(pending.timer);
      pending.reject(new BuzzTransportError(`Client closed while awaiting OK for ${id}`));
    }
    this.#pendingOks.clear();
    if (this.#ws !== undefined) {
      const ws = this.#ws;
      this.#ws = undefined;
      try {
        ws.close();
      } catch {
        // ignore
      }
    }
  }
}
