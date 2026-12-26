import { KIND, isEphemeralKind } from "../protocol/kinds.js";
import { type ParsedAuthTag, parseNipOaAuthTag } from "../protocol/nip-oa.js";
import type {
  BuzzQueryFilter,
  BuzzSubscription,
  NostrEvent,
  NostrFilter,
  PubkeyHex,
  PublishOutcome,
  PublishReceipt,
  UnsignedEvent,
} from "../protocol/types.js";
import type { AuthTagInput, BuzzSigner, FederatedIdentityProvider } from "../signers/types.js";
import { BuzzHttpTransport, type BuzzTransportHooks } from "./http.js";
import { RelayInfoCache } from "./nip11.js";
import { type CommunityUrls, parseCommunityUrls } from "./relay-url.js";
import { BuzzWsTransport, type WsConnectionState, type WsReconnectOptions } from "./ws.js";

export interface BuzzTransportOptions {
  /** Authoritative community relay URL (`community.example.org`, `https://...`, or `wss://...`). */
  readonly relay: string;
  readonly signer: BuzzSigner;
  readonly authTag?: AuthTagInput;
  readonly federatedIdentity?: FederatedIdentityProvider;
  readonly timeoutMs?: number;
  readonly infoTtlMs?: number;
  readonly verifySignatures?: boolean;
  readonly fetch?: typeof globalThis.fetch;
  readonly WebSocket?: typeof globalThis.WebSocket;
  readonly userAgent?: string;
  readonly now?: () => number;
  readonly ws?: {
    readonly autoConnect?: boolean;
    readonly authTimeoutMs?: number;
    readonly publishTimeoutMs?: number;
    readonly reconnect?: WsReconnectOptions;
    readonly onStateChange?: (state: WsConnectionState) => void;
  };
  readonly hooks?: BuzzTransportHooks;
}

/**
 * Unified single-community transport runtime combining NIP-11 capability discovery,
 * NIP-98 HTTP bridge, and NIP-42 WebSocket session management.
 */
export class BuzzTransport implements AsyncDisposable {
  readonly urls: CommunityUrls;
  readonly signer: BuzzSigner;
  readonly authTag?: ParsedAuthTag;
  readonly info: RelayInfoCache;
  readonly http: BuzzHttpTransport;
  readonly ws: BuzzWsTransport;
  readonly #autoConnectWs: boolean;
  readonly #nowSec: () => number;

  constructor(options: BuzzTransportOptions) {
    this.urls = parseCommunityUrls(options.relay);
    this.signer = options.signer;
    if (options.authTag !== undefined) {
      this.authTag = parseNipOaAuthTag(options.authTag, { allowShorthand: true });
    }
    this.#autoConnectWs = options.ws?.autoConnect ?? false;
    this.#nowSec = options.now ?? (() => Math.floor(Date.now() / 1000));
    const nowMs = (): number => (options.now ? options.now() * 1000 : Date.now());
    const fetchFn = options.fetch ?? globalThis.fetch;
    const verifySignatures = options.verifySignatures ?? true;

    this.info = new RelayInfoCache({
      urls: this.urls,
      fetch: fetchFn,
      ...(options.infoTtlMs !== undefined ? { ttlMs: options.infoTtlMs } : {}),
      nowMs,
      ...(options.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
    });

    this.http = new BuzzHttpTransport({
      urls: this.urls,
      signer: this.signer,
      info: this.info,
      ...(this.authTag !== undefined ? { authTag: this.authTag } : {}),
      ...(options.federatedIdentity !== undefined
        ? { federatedIdentity: options.federatedIdentity }
        : {}),
      fetch: fetchFn,
      timeoutMs: options.timeoutMs ?? 15_000,
      verifySignatures,
      nowSec: this.#nowSec,
      nowMs,
      ...(options.userAgent !== undefined ? { userAgent: options.userAgent } : {}),
      ...(options.hooks !== undefined ? { hooks: options.hooks } : {}),
    });

    this.ws = new BuzzWsTransport({
      urls: this.urls,
      signer: this.signer,
      info: this.info,
      ...(this.authTag !== undefined ? { authTag: this.authTag } : {}),
      ...(options.federatedIdentity !== undefined
        ? { federatedIdentity: options.federatedIdentity }
        : {}),
      ...(options.WebSocket !== undefined ? { WebSocket: options.WebSocket } : {}),
      ...(options.ws?.authTimeoutMs !== undefined
        ? { authTimeoutMs: options.ws.authTimeoutMs }
        : {}),
      ...(options.ws?.publishTimeoutMs !== undefined
        ? { publishTimeoutMs: options.ws.publishTimeoutMs }
        : {}),
      verifySignatures,
      nowSec: this.#nowSec,
      ...(options.ws?.reconnect !== undefined ? { reconnect: options.ws.reconnect } : {}),
      ...(options.ws?.onStateChange !== undefined
        ? { onStateChange: options.ws.onStateChange }
        : {}),
    });
  }

  getPublicKey(): Promise<PubkeyHex> {
    return this.signer.getPublicKey();
  }

  /** Sign an event template, automatically injecting the configured NIP-OA `auth` tag. */
  async signEvent(template: UnsignedEvent): Promise<NostrEvent> {
    const authTag = this.authTag;
    const needsAuthTag =
      authTag !== undefined &&
      template.kind !== KIND.HTTP_AUTH &&
      template.kind !== KIND.BLOSSOM_AUTH &&
      !template.tags.some((t) => t[0] === "auth");

    const finalTemplate: UnsignedEvent = {
      kind: template.kind,
      created_at: template.created_at ?? this.#nowSec(),
      tags: needsAuthTag ? [...template.tags, authTag.tag] : template.tags,
      content: template.content,
    };
    return this.signer.signEvent(finalTemplate);
  }

  /** Sign once and publish to the appropriate transport (WS for ephemeral kinds, HTTP by default). */
  async publish(
    template: UnsignedEvent,
    options?: {
      readonly transport?: "http" | "ws";
      readonly throwOnReject?: boolean;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishOutcome> {
    const signed = await this.signEvent(template);
    return this.publishSigned(signed, options);
  }

  /** Sign once and publish, guaranteeing a `PublishReceipt` (throws on rejection). */
  async publishReceipt(
    template: UnsignedEvent,
    options?: { readonly transport?: "http" | "ws"; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt> {
    const outcome = await this.publish(template, { ...options, throwOnReject: true });
    return outcome as PublishReceipt;
  }

  async publishSigned(
    event: NostrEvent,
    options?: {
      readonly transport?: "http" | "ws";
      readonly throwOnReject?: boolean;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishOutcome> {
    const useWs = options?.transport === "ws" || isEphemeralKind(event.kind);
    if (useWs) {
      if (this.ws.state !== "connected" && this.#autoConnectWs) {
        await this.ws.connect(options?.signal ? { signal: options.signal } : undefined);
      }
      return this.ws.publishSigned(event, options);
    }
    return this.http.publishSigned(event, options);
  }

  query(
    filters: BuzzQueryFilter | readonly BuzzQueryFilter[],
    options?: { readonly verify?: boolean; readonly signal?: AbortSignal },
  ): Promise<NostrEvent[]> {
    return this.http.query(filters, options);
  }

  count(
    filters: BuzzQueryFilter | readonly BuzzQueryFilter[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<{ readonly count: number; readonly approximate?: boolean }> {
    return this.http.count(filters, options);
  }

  subscribe<T>(
    filters: readonly NostrFilter[],
    mapItem: (event: NostrEvent) => T | undefined,
  ): BuzzSubscription<T> {
    return this.ws.subscribe(filters, mapItem);
  }

  async connect(options?: { readonly signal?: AbortSignal }): Promise<void> {
    await this.ws.connect(options);
  }

  async close(): Promise<void> {
    await this.ws.close();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

export interface CoreClient extends AsyncDisposable {
  readonly transport: BuzzTransport;
  getPublicKey(): Promise<PubkeyHex>;
  connect(options?: { readonly signal?: AbortSignal }): Promise<void>;
  close(): Promise<void>;
  extend<TExtension extends Record<string, unknown>>(
    factory: (transport: BuzzTransport) => TExtension,
  ): this & TExtension;
}

/**
 * Create a lightweight composable core client for extreme tree-shaking:
 * `createCoreClient(opts).extend(messagesActions).extend(channelsActions)`.
 */
export function createCoreClient(options: BuzzTransportOptions): CoreClient {
  const transport = new BuzzTransport(options);
  const core: CoreClient = {
    transport,
    getPublicKey: () => transport.getPublicKey(),
    connect: (opts) => transport.connect(opts),
    close: () => transport.close(),
    [Symbol.asyncDispose]: () => transport.close(),
    extend<TExtension extends Record<string, unknown>>(
      factory: (t: BuzzTransport) => TExtension,
    ): CoreClient & TExtension {
      const ext = factory(transport);
      return Object.assign(Object.create(null), this, ext) as CoreClient & TExtension;
    },
  };
  return core;
}
