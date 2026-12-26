import { BuzzAuthError, BuzzCapabilityError } from "../errors.js";
import { buildEventReminder, buildReadState } from "../protocol/builders/user.js";
import { normalizePubkey } from "../protocol/crypto.js";
import { decodeMessage } from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import type {
  BuzzSubscription,
  Message,
  NostrEvent,
  PubkeyInput,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface ActivityPage {
  readonly rows: readonly Record<string, unknown>[];
  readonly removed?: readonly Record<string, unknown>[];
  readonly totals?: Record<string, unknown> | null;
  readonly next?: string | null;
  readonly marker?: string;
}

export interface FeedActions {
  activity(options?: {
    readonly kinds?: readonly string[];
    readonly before?: string;
    readonly since?: string;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<ActivityPage>;
  mentions(options?: {
    readonly before?: string;
    readonly limit?: number;
    readonly unread?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<ActivityPage>;
  follows(options?: {
    readonly after?: number;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<Record<string, unknown>>;
  writeReadState(
    intents: readonly Record<string, unknown>[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<Record<string, unknown>>;
  /** Subscribe to live cross-channel mentions via NIP-LM (`buzz-live-mentions`). */
  subscribeLiveMentions(options?: {
    readonly pubkeys?: readonly PubkeyInput[];
    readonly since?: number;
    readonly limit?: number;
  }): Promise<BuzzSubscription<Message>>;
  /** Read and decrypt your NIP-RS `kind:30078` read-state blob. */
  getLegacyReadState(options?: {
    readonly dTag?: string;
    readonly signal?: AbortSignal;
  }): Promise<string | null>;
  /** Encrypt and publish your NIP-RS `kind:30078` read-state blob. */
  setLegacyReadState(
    plaintext: string,
    options?: { readonly dTag?: string; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  readonly reminders: {
    create(options: {
      readonly payload: Record<string, unknown>;
      readonly notBefore?: number;
      readonly id?: string;
      readonly signal?: AbortSignal;
    }): Promise<PublishReceipt>;
    list(options?: { readonly limit?: number; readonly signal?: AbortSignal }): Promise<
      readonly Readonly<{
        id: string;
        notBefore?: number;
        payload: Record<string, unknown>;
        raw: NostrEvent;
      }>[]
    >;
  };
}

export function createFeedActions(transport: BuzzTransport): FeedActions {
  const requireBuzzV1Base = async (signal?: AbortSignal): Promise<string> => {
    const info = await transport.info.get(signal ? { signal } : undefined);
    if (!info.buzz_v1) {
      throw new BuzzCapabilityError("buzz_v1", "Relay does not advertise /buzz/v1 accessory API");
    }
    return info.buzz_v1.base_path.replace(/\/+$/, "");
  };

  const requireNip44 = () => {
    if (!transport.signer.nip44) {
      throw new BuzzAuthError("Configured signer does not support NIP-44 encryption");
    }
    return transport.signer.nip44;
  };

  return {
    async activity(options): Promise<ActivityPage> {
      const base = await requireBuzzV1Base(options?.signal);
      return transport.http.requestJson<ActivityPage>({
        method: "GET",
        path: `${base}/me/activity`,
        query: {
          ...(options?.kinds !== undefined ? { kinds: options.kinds.join(",") } : {}),
          ...(options?.before !== undefined ? { before: options.before } : {}),
          ...(options?.since !== undefined ? { since: options.since } : {}),
          ...(options?.limit !== undefined ? { limit: options.limit } : {}),
        },
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    async mentions(options): Promise<ActivityPage> {
      const base = await requireBuzzV1Base(options?.signal);
      return transport.http.requestJson<ActivityPage>({
        method: "GET",
        path: `${base}/me/mentions`,
        query: {
          ...(options?.before !== undefined ? { before: options.before } : {}),
          ...(options?.limit !== undefined ? { limit: options.limit } : {}),
          ...(options?.unread !== undefined ? { unread: options.unread } : {}),
        },
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    async follows(options): Promise<Record<string, unknown>> {
      const base = await requireBuzzV1Base(options?.signal);
      return transport.http.requestJson<Record<string, unknown>>({
        method: "GET",
        path: `${base}/me/follows`,
        query: {
          ...(options?.after !== undefined ? { after: options.after } : {}),
          ...(options?.limit !== undefined ? { limit: options.limit } : {}),
        },
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    async writeReadState(intents, options): Promise<Record<string, unknown>> {
      const base = await requireBuzzV1Base(options?.signal);
      return transport.http.requestJson<Record<string, unknown>>({
        method: "POST",
        path: `${base}/me/read-state`,
        body: JSON.stringify({ intents }),
        contentType: "application/json",
        auth: "nip98",
        retryable: false,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    async subscribeLiveMentions(options): Promise<BuzzSubscription<Message>> {
      const info = await transport.info.requireExtension("buzz-live-mentions");
      const lm = info.live_mentions;
      const me = await transport.getPublicKey();
      const targetPubkeys =
        options?.pubkeys !== undefined && options.pubkeys.length > 0
          ? options.pubkeys.map((pk) => normalizePubkey(pk))
          : [me];
      const markerTag = `#${lm?.marker.tag ?? "t"}` as `#${string}`;
      const markerVal = lm?.marker.value ?? "buzz:mentions";
      return transport.subscribe(
        [
          {
            kinds: lm?.kinds ?? [KIND.STREAM_MESSAGE, KIND.STREAM_MESSAGE_EDIT],
            "#p": targetPubkeys,
            [markerTag]: [markerVal],
            ...(options?.since !== undefined ? { since: options.since } : {}),
            ...(options?.limit !== undefined ? { limit: options.limit } : {}),
          },
        ],
        (ev) => decodeMessage(ev),
      );
    },

    async getLegacyReadState(options): Promise<string | null> {
      const nip44 = requireNip44();
      const me = await transport.getPublicKey();
      const events = await transport.query(
        {
          kinds: [KIND.READ_STATE],
          authors: [me],
          "#d": [options?.dTag ?? "buzz:read-state"],
          limit: 1,
        },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const first = events[0];
      if (!first) return null;
      return nip44.decrypt(me, first.content);
    },

    async setLegacyReadState(plaintext, options): Promise<PublishReceipt> {
      const nip44 = requireNip44();
      const me = await transport.getPublicKey();
      const encryptedContent = await nip44.encrypt(me, plaintext);
      return transport.publishReceipt(
        buildReadState({
          ...(options?.dTag !== undefined ? { dTag: options.dTag } : {}),
          encryptedContent,
        }),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    reminders: {
      async create(options): Promise<PublishReceipt> {
        const nip44 = requireNip44();
        const me = await transport.getPublicKey();
        const encryptedContent = await nip44.encrypt(me, JSON.stringify(options.payload));
        return transport.publishReceipt(
          buildEventReminder({
            ...(options.id !== undefined ? { id: options.id } : {}),
            ...(options.notBefore !== undefined ? { notBefore: options.notBefore } : {}),
            encryptedContent,
          }),
          options.signal ? { signal: options.signal } : undefined,
        );
      },

      async list(options) {
        const nip44 = requireNip44();
        const me = await transport.getPublicKey();
        const events = await transport.query(
          { kinds: [KIND.EVENT_REMINDER], authors: [me], limit: options?.limit ?? 100 },
          options?.signal ? { signal: options.signal } : undefined,
        );
        const results: {
          id: string;
          notBefore?: number;
          payload: Record<string, unknown>;
          raw: NostrEvent;
        }[] = [];
        for (const ev of events) {
          try {
            const plain = await nip44.decrypt(me, ev.content);
            const payload = JSON.parse(plain) as Record<string, unknown>;
            const id = ev.tags.find((t) => t[0] === "d")?.[1] ?? ev.id;
            const rawNb = ev.tags.find((t) => t[0] === "not_before")?.[1];
            const notBefore = rawNb !== undefined ? Number.parseInt(rawNb, 10) : undefined;
            results.push({
              id,
              ...(notBefore !== undefined && Number.isFinite(notBefore) ? { notBefore } : {}),
              payload,
              raw: ev,
            });
          } catch {
            // Skip unreadable reminder entries
          }
        }
        return results;
      },
    },
  };
}

export function feedActions(transport: BuzzTransport): { readonly feed: FeedActions } {
  return { feed: createFeedActions(transport) };
}
