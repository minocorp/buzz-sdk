import {
  buildCustomEmojiReaction,
  buildReaction,
  buildRemoveReaction,
} from "../protocol/builders/reaction.js";
import { normalizeEventId } from "../protocol/crypto.js";
import { aggregateReactions } from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import type {
  ChannelIdInput,
  CustomEmoji,
  EventIdInput,
  PubkeyInput,
  PublishReceipt,
  ReactionSummary,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface ReactionsActions {
  add(options: {
    readonly messageId: EventIdInput;
    readonly emoji: string;
    readonly channelId?: ChannelIdInput;
    readonly authorPubkey?: PubkeyInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  addCustom(options: {
    readonly messageId: EventIdInput;
    readonly emoji: CustomEmoji;
    readonly channelId?: ChannelIdInput;
    readonly authorPubkey?: PubkeyInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  remove(
    reactionEventId: EventIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  list(
    messageId: EventIdInput,
    options?: { readonly limit?: number; readonly signal?: AbortSignal },
  ): Promise<ReactionSummary[]>;
}

export function createReactionsActions(transport: BuzzTransport): ReactionsActions {
  return {
    add(options): Promise<PublishReceipt> {
      const event = buildReaction({
        targetEventId: options.messageId,
        emoji: options.emoji,
        ...(options.channelId !== undefined ? { channelId: options.channelId } : {}),
        ...(options.authorPubkey !== undefined ? { authorPubkey: options.authorPubkey } : {}),
      });
      return transport.publishReceipt(
        event,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    addCustom(options): Promise<PublishReceipt> {
      const event = buildCustomEmojiReaction({
        targetEventId: options.messageId,
        emoji: options.emoji,
        ...(options.channelId !== undefined ? { channelId: options.channelId } : {}),
        ...(options.authorPubkey !== undefined ? { authorPubkey: options.authorPubkey } : {}),
      });
      return transport.publishReceipt(
        event,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    remove(reactionEventId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildRemoveReaction(reactionEventId),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async list(messageId, options): Promise<ReactionSummary[]> {
      const id = normalizeEventId(messageId, "messageId");
      const [reactions, deletions] = await Promise.all([
        transport.query(
          { kinds: [KIND.REACTION], "#e": [id], limit: options?.limit ?? 500 },
          options?.signal ? { signal: options.signal } : undefined,
        ),
        transport.query(
          { kinds: [KIND.DELETION], "#k": [String(KIND.REACTION)], limit: 500 },
          options?.signal ? { signal: options.signal } : undefined,
        ),
      ]);
      const deletedIds = new Set<string>();
      for (const del of deletions) {
        for (const tag of del.tags) {
          if (tag[0] === "e" && tag[1] !== undefined) deletedIds.add(tag[1].toLowerCase());
        }
      }
      return aggregateReactions(reactions, deletedIds);
    },
  };
}

export function reactionsActions(transport: BuzzTransport): {
  readonly reactions: ReactionsActions;
} {
  return { reactions: createReactionsActions(transport) };
}
