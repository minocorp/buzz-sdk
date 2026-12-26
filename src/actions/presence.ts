import {
  buildAgentPresence,
  buildPresenceUpdate,
  buildTypingIndicator,
} from "../protocol/builders/user.js";
import { normalizeChannelId } from "../protocol/crypto.js";
import { KIND } from "../protocol/kinds.js";
import type {
  BuzzSubscription,
  ChannelIdInput,
  EventIdInput,
  NostrEvent,
  PubkeyInput,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface PresenceActions {
  /** Publish ephemeral presence status (`kind:20001`, WS-only). */
  set(status: string, options?: { readonly signal?: AbortSignal }): Promise<PublishReceipt>;
  /** Publish owner-authored presence for owned agents (`kind:20003`, WS-only, max 256). */
  setAgents(
    agentPubkeys: readonly PubkeyInput[],
    status: "online" | "away" | "offline",
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  /** Publish ephemeral typing indicator (`kind:20002`, WS-only). */
  typing(
    channelId: ChannelIdInput,
    options?: { readonly rootEventId?: EventIdInput; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  /** Subscribe to live presence/typing events over WebSocket. */
  subscribe(options?: {
    readonly channelId?: ChannelIdInput;
    readonly kinds?: readonly number[];
  }): BuzzSubscription<NostrEvent>;
}

export function createPresenceActions(transport: BuzzTransport): PresenceActions {
  return {
    set(status, options): Promise<PublishReceipt> {
      return transport.publishReceipt(buildPresenceUpdate(status), {
        transport: "ws",
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    setAgents(agentPubkeys, status, options): Promise<PublishReceipt> {
      return transport.publishReceipt(buildAgentPresence(agentPubkeys, status), {
        transport: "ws",
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    typing(channelId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildTypingIndicator({
          channelId,
          ...(options?.rootEventId !== undefined ? { rootEventId: options.rootEventId } : {}),
        }),
        {
          transport: "ws",
          ...(options?.signal !== undefined ? { signal: options.signal } : {}),
        },
      );
    },

    subscribe(options): BuzzSubscription<NostrEvent> {
      const kinds = options?.kinds ?? [KIND.PRESENCE_UPDATE, KIND.TYPING_INDICATOR];
      return transport.subscribe(
        [
          {
            kinds,
            ...(options?.channelId !== undefined
              ? { "#h": [normalizeChannelId(options.channelId)] }
              : {}),
          },
        ],
        (ev) => ev,
      );
    },
  };
}

export function presenceActions(transport: BuzzTransport): { readonly presence: PresenceActions } {
  return { presence: createPresenceActions(transport) };
}
