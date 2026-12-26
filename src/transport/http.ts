import {
  BuzzAuthError,
  BuzzConflictError,
  BuzzDeliveryUnknownError,
  BuzzNotSentError,
  BuzzPermissionError,
  BuzzRateLimitError,
  BuzzRejectedError,
  BuzzTransportError,
  extractRelayErrorMessage,
  parseRejectionMessage,
  parseRetryInSeconds,
} from "../errors.js";
import { buildNip98AuthEvent } from "../protocol/builders/domain.js";
import { encodeBase64, sha256Hex, utf8ToBytes } from "../protocol/crypto.js";
import { executesWithoutDedup } from "../protocol/kinds.js";
import type { ParsedAuthTag } from "../protocol/nip-oa.js";
import type {
  BuzzQueryFilter,
  NostrEvent,
  PublishOutcome,
  PublishReceipt,
  UnsignedEvent,
} from "../protocol/types.js";
import type { BuzzSigner, FederatedIdentityProvider } from "../signers/types.js";
import type { RelayInfoCache } from "./nip11.js";
import { type CommunityUrls, resolveCommunityHttpUrl } from "./relay-url.js";

const RETRY_BASE_MS = [500, 1_500] as const;
const MAX_ATTEMPTS = 3;
const MAX_FI_REFRESH_ROUNDS = 3;
const MAX_RETRY_IN_SECONDS = 30;

export interface BuzzTransportHooks {
  readonly onHttpRequest?: (info: {
    readonly method: string;
    readonly url: string;
    readonly attempt: number;
  }) => void;
  readonly onHttpResponse?: (info: {
    readonly method: string;
    readonly url: string;
    readonly status: number;
    readonly durationMs: number;
  }) => void;
  readonly onRetry?: (info: {
    readonly method: string;
    readonly url: string;
    readonly attempt: number;
    readonly delayMs: number;
    readonly reason: string;
  }) => void;
}

export interface BuzzHttpTransportOptions {
  readonly urls: CommunityUrls;
  readonly signer: BuzzSigner;
  readonly info: RelayInfoCache;
  readonly authTag?: ParsedAuthTag;
  readonly federatedIdentity?: FederatedIdentityProvider;
  readonly fetch: typeof globalThis.fetch;
  readonly timeoutMs: number;
  readonly verifySignatures: boolean;
  readonly nowSec: () => number;
  readonly nowMs: () => number;
  readonly random?: () => number;
  readonly userAgent?: string;
  readonly hooks?: BuzzTransportHooks;
}

export interface HttpRequestOptions {
  readonly method: "GET" | "POST" | "PUT" | "DELETE" | "HEAD";
  readonly path: string;
  readonly query?: Readonly<Record<string, string | number | boolean | undefined>>;
  readonly body?: string | Uint8Array;
  readonly contentType?: string;
  readonly auth?: "nip98" | "none" | "custom";
  readonly authorizationHeader?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly retryable?: boolean;
  readonly signal?: AbortSignal;
}

function isAbortError(err: unknown): boolean {
  return err instanceof Error && (err.name === "AbortError" || err.name === "TimeoutError");
}

function isConnectRefusedError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const cause = (err as { cause?: { code?: unknown } }).cause;
  const code = typeof cause?.code === "string" ? cause.code : "";
  return (
    code === "ECONNREFUSED" ||
    code === "ENOTFOUND" ||
    code === "EAI_AGAIN" ||
    code === "EHOSTUNREACH"
  );
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new Error("Aborted"));
      return;
    }
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason ?? new Error("Aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function buildQueryString(
  query: Readonly<Record<string, string | number | boolean | undefined>> | undefined,
): string {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v !== undefined) params.set(k, String(v));
  }
  const qs = params.toString();
  return qs.length > 0 ? `?${qs}` : "";
}

/**
 * Policy-enforcing HTTP transport for Buzz relays:
 * - Fresh NIP-98 (`kind:27235`) proof with nonce + payload SHA-256 on every attempt
 * - NIP-OA `x-auth-tag` and NIP-FI `Nostr-Federated-Identity` headers with expiry refresh
 * - 429 `retry in Ns` + full-jitter exponential backoff
 * - Dedup-aware write retries with `BuzzNotSentError` vs `BuzzDeliveryUnknownError` guarantees
 */
export class BuzzHttpTransport {
  readonly #opts: BuzzHttpTransportOptions;
  readonly #random: () => number;

  constructor(options: BuzzHttpTransportOptions) {
    this.#opts = options;
    this.#random = options.random ?? (() => Math.random());
  }

  async #buildAuthHeaders(
    method: string,
    url: string,
    bodyBytes: Uint8Array | undefined,
    authMode: "nip98" | "none" | "custom",
    customAuth: string | undefined,
    forceRefreshFi: boolean,
    signal?: AbortSignal,
  ): Promise<Record<string, string>> {
    const headers: Record<string, string> = {};
    if (this.#opts.userAgent !== undefined) {
      headers["User-Agent"] = this.#opts.userAgent;
    }
    if (authMode === "custom" && customAuth !== undefined) {
      headers.Authorization = customAuth;
    } else if (authMode === "nip98") {
      const nip98Template: UnsignedEvent = buildNip98AuthEvent({
        url,
        method,
        ...(bodyBytes !== undefined && bodyBytes.length > 0
          ? { payloadSha256: sha256Hex(bodyBytes) }
          : {}),
        createdAt: this.#opts.nowSec(),
      });
      const signedNip98 = await this.#opts.signer.signEvent(nip98Template);
      headers.Authorization = `Nostr ${encodeBase64(utf8ToBytes(JSON.stringify(signedNip98)))}`;
    }

    if (authMode !== "none" && this.#opts.authTag !== undefined) {
      headers["x-auth-tag"] = this.#opts.authTag.json;
    }
    if (authMode !== "none" && this.#opts.federatedIdentity !== undefined) {
      const assertion = await this.#opts.federatedIdentity.getAssertion(
        this.#opts.urls.httpBaseUrl,
        {
          forceRefresh: forceRefreshFi,
          ...(signal !== undefined ? { signal } : {}),
        },
      );
      if (assertion) {
        headers["Nostr-Federated-Identity"] = `Bearer ${assertion}`;
      }
    }
    return headers;
  }

  /** Execute a raw HTTP request with NIP-98 auth, NIP-FI refresh, and safe retry policy. */
  async request(options: HttpRequestOptions): Promise<Response> {
    const qs = buildQueryString(options.query);
    const url = `${resolveCommunityHttpUrl(this.#opts.urls, options.path)}${qs}`;
    const authMode = options.auth ?? "nip98";
    const retryable = options.retryable ?? (options.method === "GET" || options.method === "HEAD");
    const bodyBytes =
      options.body === undefined
        ? undefined
        : typeof options.body === "string"
          ? utf8ToBytes(options.body)
          : options.body;

    let fiRounds = 0;
    let attempt = 0;

    while (true) {
      if (options.signal?.aborted) {
        throw new BuzzNotSentError("Request aborted before sending", {
          retryable: false,
          cause: options.signal.reason,
        });
      }

      const authHeaders = await this.#buildAuthHeaders(
        options.method,
        url,
        bodyBytes,
        authMode,
        options.authorizationHeader,
        fiRounds > 0,
        options.signal,
      );
      const headers: Record<string, string> = {
        ...authHeaders,
        ...(options.contentType !== undefined ? { "Content-Type": options.contentType } : {}),
        ...(options.headers ?? {}),
      };

      const controller = new AbortController();
      const timer = setTimeout(
        () => controller.abort(new Error(`HTTP request timed out after ${this.#opts.timeoutMs}ms`)),
        this.#opts.timeoutMs,
      );
      const combinedSignal =
        options.signal !== undefined
          ? AbortSignal.any([options.signal, controller.signal])
          : controller.signal;

      const startMs = this.#opts.nowMs();
      this.#opts.hooks?.onHttpRequest?.({ method: options.method, url, attempt });

      let res: Response;
      try {
        const init: RequestInit = {
          method: options.method,
          headers,
          signal: combinedSignal,
        };
        if (bodyBytes !== undefined) {
          init.body = new Uint8Array(bodyBytes);
        }
        res = await this.#opts.fetch(url, init);
      } catch (err) {
        clearTimeout(timer);
        if (options.signal?.aborted) {
          throw new BuzzNotSentError("Request aborted", { retryable: false, cause: err });
        }
        const preRelay = isConnectRefusedError(err);
        if (retryable && attempt < MAX_ATTEMPTS - 1) {
          const delayMs = Math.floor((RETRY_BASE_MS[attempt] ?? 1500) * this.#random());
          this.#opts.hooks?.onRetry?.({
            method: options.method,
            url,
            attempt: attempt + 1,
            delayMs,
            reason: err instanceof Error ? err.message : "network error",
          });
          attempt += 1;
          await sleep(delayMs, options.signal);
          continue;
        }
        if (preRelay) {
          throw new BuzzNotSentError(`Failed to connect to relay ${this.#opts.urls.httpBaseUrl}`, {
            retryable: true,
            cause: err,
          });
        }
        throw new BuzzTransportError(
          isAbortError(err)
            ? `Relay HTTP request timed out after ${this.#opts.timeoutMs}ms`
            : `Relay HTTP network error: ${err instanceof Error ? err.message : String(err)}`,
          { retryable: true, cause: err },
        );
      } finally {
        clearTimeout(timer);
      }

      this.#opts.hooks?.onHttpResponse?.({
        method: options.method,
        url,
        status: res.status,
        durationMs: this.#opts.nowMs() - startMs,
      });

      // NIP-FI assertion expired / rejected -> force-refresh up to 3 rounds
      if (
        (res.status === 401 || res.status === 403) &&
        this.#opts.federatedIdentity !== undefined &&
        fiRounds < MAX_FI_REFRESH_ROUNDS - 1
      ) {
        const clonedText = await res.clone().text();
        if (
          clonedText.toLowerCase().includes("evidence") ||
          clonedText.toLowerCase().includes("federated") ||
          clonedText.toLowerCase().includes("expired")
        ) {
          fiRounds += 1;
          continue;
        }
      }

      // 429 Rate limit -> honor `retry in Ns` or jitter backoff
      if (res.status === 429) {
        const bodyText = await res.text();
        const extracted = extractRelayErrorMessage(bodyText) ?? bodyText;
        const retrySecs = parseRetryInSeconds(extracted, MAX_RETRY_IN_SECONDS);
        const retryAfterMs =
          retrySecs !== undefined
            ? retrySecs * 1000
            : Math.floor((RETRY_BASE_MS[attempt] ?? 1500) * this.#random());
        if (attempt < MAX_ATTEMPTS - 1) {
          this.#opts.hooks?.onRetry?.({
            method: options.method,
            url,
            attempt: attempt + 1,
            delayMs: retryAfterMs,
            reason: `429: ${extracted}`,
          });
          attempt += 1;
          await sleep(retryAfterMs, options.signal);
          continue;
        }
        throw new BuzzRateLimitError(extracted || "Relay rate limited (HTTP 429)", {
          status: 429,
          retryAfterMs,
        });
      }

      // 502-504 transient proxy errors
      if (res.status >= 502 && res.status <= 504 && retryable && attempt < MAX_ATTEMPTS - 1) {
        const delayMs = Math.floor((RETRY_BASE_MS[attempt] ?? 1500) * this.#random());
        this.#opts.hooks?.onRetry?.({
          method: options.method,
          url,
          attempt: attempt + 1,
          delayMs,
          reason: `HTTP ${res.status}`,
        });
        attempt += 1;
        await sleep(delayMs, options.signal);
        continue;
      }

      return res;
    }
  }

  /** Execute an HTTP request and decode a JSON response, mapping relay errors cleanly. */
  async requestJson<T>(options: HttpRequestOptions): Promise<T> {
    const res = await this.request(options);
    const text = await res.text();
    if (!res.ok) {
      throw this.#mapHttpError(res.status, text);
    }
    if (text.length === 0) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch (err) {
      throw new BuzzTransportError(`Invalid JSON response from relay (HTTP ${res.status})`, {
        status: res.status,
        retryable: false,
        cause: err,
      });
    }
  }

  #mapHttpError(status: number, bodyText: string): Error {
    const msg = extractRelayErrorMessage(bodyText) ?? (bodyText.trim() || `HTTP ${status}`);
    if (status === 401) return new BuzzAuthError(msg, { status });
    if (status === 403) {
      const lower = msg.toLowerCase();
      if (lower.includes("auth") || lower.includes("evidence") || lower.includes("nip-fi")) {
        return new BuzzAuthError(msg, { status });
      }
      return new BuzzPermissionError(msg, { status });
    }
    if (status === 409) return new BuzzConflictError(msg, { status });
    if (status === 429) {
      const retrySecs = parseRetryInSeconds(msg, MAX_RETRY_IN_SECONDS);
      return new BuzzRateLimitError(msg, {
        status,
        ...(retrySecs !== undefined ? { retryAfterMs: retrySecs * 1000 } : {}),
      });
    }
    return new BuzzTransportError(msg, { status, retryable: status >= 500 });
  }

  /**
   * Publish a frozen, already-signed `NostrEvent` via `POST /events`.
   *
   * - Deduped stored events retry the EXACT frozen event body with a fresh NIP-98 nonce.
   * - Non-deduped command kinds (`9040-9044`, `9030-9036`, `28936`) NEVER retry ambiguous
   *   failures and immediately throw `BuzzDeliveryUnknownError`.
   */
  async publishSigned(
    event: NostrEvent,
    options?: { readonly throwOnReject?: boolean; readonly signal?: AbortSignal },
  ): Promise<PublishOutcome> {
    const body = JSON.stringify(event);
    const nonDeduped = executesWithoutDedup(event.kind);
    let res: Response;
    try {
      res = await this.request({
        method: "POST",
        path: "/events",
        body,
        contentType: "application/json",
        auth: "nip98",
        retryable: !nonDeduped,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    } catch (err) {
      if (
        err instanceof BuzzNotSentError ||
        err instanceof BuzzRateLimitError ||
        err instanceof BuzzAuthError
      ) {
        throw err;
      }
      throw new BuzzDeliveryUnknownError(
        `Event ${event.id} delivery outcome is unknown: ${err instanceof Error ? err.message : String(err)}`,
        {
          event,
          ...(err instanceof BuzzTransportError && err.status !== undefined
            ? { status: err.status }
            : {}),
          cause: err,
        },
      );
    }

    let text: string;
    try {
      text = await res.text();
    } catch (err) {
      throw new BuzzDeliveryUnknownError(
        `Failed reading relay response body for event ${event.id}`,
        { event, status: res.status, cause: err },
      );
    }

    if (res.status >= 502 && res.status <= 504) {
      throw new BuzzDeliveryUnknownError(
        `Relay gateway returned HTTP ${res.status} for event ${event.id}; delivery unknown`,
        { event, status: res.status },
      );
    }

    const msg = extractRelayErrorMessage(text) ?? text.trim();

    if (res.status === 409) {
      throw new BuzzConflictError(msg || "Conflict", { status: 409, eventId: event.id });
    }
    if (res.status === 401) {
      throw new BuzzAuthError(msg || "Unauthorized", { status: 401 });
    }
    if (res.status === 403) {
      throw new BuzzPermissionError(msg || "Forbidden", { status: 403, eventId: event.id });
    }

    let parsed: { accepted?: unknown; event_id?: unknown; message?: unknown; error?: unknown } = {};
    try {
      parsed = JSON.parse(text) as typeof parsed;
    } catch {
      if (!res.ok) {
        const { prefix, reason } = parseRejectionMessage(msg);
        if (options?.throwOnReject === false) {
          return { status: "rejected", eventId: event.id, event, prefix, reason, message: msg };
        }
        throw new BuzzRejectedError(msg, { eventId: event.id, prefix, reason, status: res.status });
      }
    }

    const replyMessage =
      typeof parsed.message === "string"
        ? parsed.message
        : typeof parsed.error === "string"
          ? parsed.error
          : msg;

    if (res.ok && parsed.accepted === true) {
      const isDuplicate = replyMessage.toLowerCase().startsWith("duplicate:");
      const receipt: PublishReceipt = {
        status: isDuplicate ? "duplicate" : "accepted",
        eventId: event.id,
        event,
        message: replyMessage,
      };
      return receipt;
    }

    const { prefix, reason } = parseRejectionMessage(replyMessage);
    if (prefix === "duplicate") {
      return {
        status: "duplicate",
        eventId: event.id,
        event,
        message: replyMessage,
      };
    }

    if (options?.throwOnReject === false) {
      return {
        status: "rejected",
        eventId: event.id,
        event,
        prefix,
        reason,
        message: replyMessage,
      };
    }

    if (prefix === "restricted") {
      throw new BuzzPermissionError(replyMessage, { status: res.status, eventId: event.id });
    }
    if (prefix === "conflict") {
      throw new BuzzConflictError(replyMessage, { status: res.status, eventId: event.id });
    }
    if (prefix === "auth-required") {
      throw new BuzzAuthError(replyMessage, { status: res.status });
    }
    throw new BuzzRejectedError(replyMessage || `Event rejected (HTTP ${res.status})`, {
      eventId: event.id,
      prefix,
      reason,
      status: res.status,
    });
  }

  /** Query events via `POST /query` with one or more filters. */
  async query(
    filters: BuzzQueryFilter | readonly BuzzQueryFilter[],
    options?: { readonly verify?: boolean; readonly signal?: AbortSignal },
  ): Promise<NostrEvent[]> {
    const payload = Array.isArray(filters) ? filters : filters;
    const raw = await this.requestJson<unknown>({
      method: "POST",
      path: "/query",
      body: JSON.stringify(payload),
      contentType: "application/json",
      auth: "nip98",
      retryable: true,
      ...(options?.signal !== undefined ? { signal: options.signal } : {}),
    });
    const events: NostrEvent[] = Array.isArray(raw)
      ? (raw as NostrEvent[])
      : typeof raw === "object" &&
          raw !== null &&
          Array.isArray((raw as { events?: unknown }).events)
        ? (raw as { events: NostrEvent[] }).events
        : [];
    const shouldVerify = options?.verify ?? this.#opts.verifySignatures;
    if (!shouldVerify) return events;

    const verified: NostrEvent[] = [];
    for (const ev of events) {
      if (
        await this.#opts.info.verifyEvent(
          ev,
          options?.signal ? { signal: options.signal } : undefined,
        )
      ) {
        verified.push(ev);
      }
    }
    return verified;
  }

  /** Count matching events via `POST /count`. */
  async count(
    filters: BuzzQueryFilter | readonly BuzzQueryFilter[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<{ readonly count: number; readonly approximate?: boolean }> {
    const raw = await this.requestJson<{ count?: unknown; approximate?: unknown }>({
      method: "POST",
      path: "/count",
      body: JSON.stringify(filters),
      contentType: "application/json",
      auth: "nip98",
      retryable: true,
      ...(options?.signal !== undefined ? { signal: options.signal } : {}),
    });
    const count = typeof raw.count === "number" ? raw.count : 0;
    return {
      count,
      ...(typeof raw.approximate === "boolean" ? { approximate: raw.approximate } : {}),
    };
  }
}
