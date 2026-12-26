import { normalizeChannelId, normalizePubkey, randomUuid } from "../protocol/crypto.js";
import type { PubkeyInput } from "../protocol/types.js";
import type { BuzzSigner } from "../signers/types.js";
import { BuzzHttpTransport, type BuzzTransportHooks } from "../transport/http.js";
import { RelayInfoCache } from "../transport/nip11.js";
import { parseCommunityUrls } from "../transport/relay-url.js";

export interface OperatorClientOptions {
  /** Deployment-root endpoint URL (separate from individual community hosts). */
  readonly endpoint: string;
  /** Operator keypair signer authorized on the deployment root. */
  readonly signer: BuzzSigner;
  readonly timeoutMs?: number;
  readonly fetch?: typeof globalThis.fetch;
  readonly now?: () => number;
  readonly userAgent?: string;
  readonly hooks?: BuzzTransportHooks;
}

export interface OperatorClient {
  readonly endpoint: string;
  readonly communities: {
    listOwned(options?: { readonly signal?: AbortSignal }): Promise<unknown>;
    listJoined(options?: { readonly signal?: AbortSignal }): Promise<unknown>;
    provision(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    archive(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    unarchive(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    /** Submit idempotent owner-attested deletion (auto-generates correlation UUID if omitted). */
    delete(
      payload: Readonly<Record<string, unknown>> & { readonly request_id?: string },
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    availability(
      query: Readonly<Record<string, string>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    transfer(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    listMembers(
      query: Readonly<Record<string, string>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    writeMember(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    mintInvite(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    getMembershipPolicy(
      query: Readonly<Record<string, string>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    setMembershipPolicy(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    getNipFiBinding(
      query: Readonly<Record<string, string>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    getNipFiPolicy(
      query: Readonly<Record<string, string>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    setNipFiPolicy(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    getNipFiAllowlist(
      query: Readonly<Record<string, string>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    setNipFiAllowlist(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
  };
  readonly listener: {
    registerPubkeys(
      payload: Readonly<Record<string, unknown>>,
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
    removePubkeys(
      pubkeys: readonly PubkeyInput[],
      options?: { readonly signal?: AbortSignal },
    ): Promise<unknown>;
  };
}

/**
 * Create a deployment-root `OperatorClient` for `/operator/*` multi-community management.
 * Intentionally separated from `BuzzClient` to enforce the single-community host boundary.
 */
export function createOperatorClient(options: OperatorClientOptions): OperatorClient {
  const urls = parseCommunityUrls(options.endpoint);
  const fetchFn = options.fetch ?? globalThis.fetch;
  const nowSec = options.now ?? (() => Math.floor(Date.now() / 1000));
  const nowMs = (): number => (options.now ? options.now() * 1000 : Date.now());
  const info = new RelayInfoCache({ urls, fetch: fetchFn, nowMs });

  const http = new BuzzHttpTransport({
    urls,
    signer: options.signer,
    info,
    fetch: fetchFn,
    timeoutMs: options.timeoutMs ?? 15_000,
    verifySignatures: false,
    nowSec,
    nowMs,
    ...(options.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
    ...(options.hooks !== undefined ? { hooks: options.hooks } : {}),
  });

  const get = (
    path: string,
    query?: Readonly<Record<string, string>>,
    signal?: AbortSignal,
  ): Promise<unknown> =>
    http.requestJson({
      method: "GET",
      path,
      ...(query !== undefined ? { query } : {}),
      auth: "nip98",
      retryable: true,
      ...(signal !== undefined ? { signal } : {}),
    });

  const post = (
    path: string,
    payload: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ): Promise<unknown> =>
    http.requestJson({
      method: "POST",
      path,
      body: JSON.stringify(payload),
      contentType: "application/json",
      auth: "nip98",
      retryable: false,
      ...(signal !== undefined ? { signal } : {}),
    });

  return {
    endpoint: urls.httpBaseUrl,
    communities: {
      listOwned: (opts) => get("/operator/communities", undefined, opts?.signal),
      listJoined: (opts) => get("/operator/communities/joined", undefined, opts?.signal),
      provision: (payload, opts) => post("/operator/communities", payload, opts?.signal),
      archive: (payload, opts) => post("/operator/communities/archive", payload, opts?.signal),
      unarchive: (payload, opts) => post("/operator/communities/unarchive", payload, opts?.signal),
      delete: (payload, opts) => {
        const requestId =
          payload.request_id !== undefined
            ? normalizeChannelId(payload.request_id, "request_id")
            : randomUuid();
        return post(
          "/operator/communities/delete",
          { ...payload, request_id: requestId },
          opts?.signal,
        );
      },
      availability: (query, opts) => get("/operator/communities/availability", query, opts?.signal),
      transfer: (payload, opts) => post("/operator/communities/transfer", payload, opts?.signal),
      listMembers: (query, opts) => get("/operator/communities/members", query, opts?.signal),
      writeMember: (payload, opts) => post("/operator/communities/members", payload, opts?.signal),
      mintInvite: (payload, opts) => post("/operator/communities/invites", payload, opts?.signal),
      getMembershipPolicy: (query, opts) =>
        get("/operator/communities/membership-policy", query, opts?.signal),
      setMembershipPolicy: (payload, opts) =>
        post("/operator/communities/membership-policy", payload, opts?.signal),
      getNipFiBinding: (query, opts) =>
        get("/operator/communities/nip-fi-binding", query, opts?.signal),
      getNipFiPolicy: (query, opts) =>
        get("/operator/communities/nip-fi-policy", query, opts?.signal),
      setNipFiPolicy: (payload, opts) =>
        post("/operator/communities/nip-fi-policy", payload, opts?.signal),
      getNipFiAllowlist: (query, opts) =>
        get("/operator/communities/nip-fi-allowlist", query, opts?.signal),
      setNipFiAllowlist: (payload, opts) =>
        post("/operator/communities/nip-fi-allowlist", payload, opts?.signal),
    },
    listener: {
      registerPubkeys: (payload, opts) => post("/operator/listener/pubkeys", payload, opts?.signal),
      removePubkeys: (pubkeys, opts) =>
        http.requestJson({
          method: "DELETE",
          path: "/operator/listener/pubkeys",
          body: JSON.stringify({ pubkeys: pubkeys.map((pk) => normalizePubkey(pk)) }),
          contentType: "application/json",
          auth: "nip98",
          retryable: false,
          ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
        }),
    },
  };
}
