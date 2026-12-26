import { buildHuddleEvent } from "../protocol/builders/domain.js";
import { KIND } from "../protocol/kinds.js";
import type { ChannelIdInput, PublishReceipt } from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

/** Huddle Nostr lifecycle actions. For binary Opus audio streaming, use `buzz-sdk/huddle`. */
export interface HuddlesActions {
  start(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  join(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  leave(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  end(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  react(
    channelId: ChannelIdInput,
    emoji: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
}

export function createHuddlesActions(transport: BuzzTransport): HuddlesActions {
  return {
    start: (channelId, options) =>
      transport.publishReceipt(
        buildHuddleEvent(KIND.HUDDLE_STARTED, channelId),
        options?.signal ? { signal: options.signal } : undefined,
      ),
    join: (channelId, options) =>
      transport.publishReceipt(
        buildHuddleEvent(KIND.HUDDLE_PARTICIPANT_JOINED, channelId),
        options?.signal ? { signal: options.signal } : undefined,
      ),
    leave: (channelId, options) =>
      transport.publishReceipt(
        buildHuddleEvent(KIND.HUDDLE_PARTICIPANT_LEFT, channelId),
        options?.signal ? { signal: options.signal } : undefined,
      ),
    end: (channelId, options) =>
      transport.publishReceipt(
        buildHuddleEvent(KIND.HUDDLE_ENDED, channelId),
        options?.signal ? { signal: options.signal } : undefined,
      ),
    react: (channelId, emoji, options) =>
      transport.publishReceipt(buildHuddleEvent(KIND.HUDDLE_REACTION, channelId, emoji), {
        transport: "ws",
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      }),
  };
}

export function huddlesActions(transport: BuzzTransport): { readonly huddles: HuddlesActions } {
  return { huddles: createHuddlesActions(transport) };
}
