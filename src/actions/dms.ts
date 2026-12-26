import { buildDmAddMember, buildDmHide, buildDmOpen } from "../protocol/builders/dm.js";
import { normalizeChannelId } from "../protocol/crypto.js";
import { decodeChannelMetadata } from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import type {
  Channel,
  ChannelId,
  ChannelIdInput,
  DirectMessageHistory,
  PubkeyInput,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface DmsActions {
  open(options: {
    readonly pubkeys: readonly PubkeyInput[];
    readonly includeHistory?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly dmId?: ChannelId; readonly receipt: PublishReceipt }>;
  addMembers(
    channelId: ChannelIdInput,
    options: {
      readonly pubkeys: readonly PubkeyInput[];
      readonly history?: DirectMessageHistory;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishReceipt>;
  hide(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  list(options?: { readonly limit?: number; readonly signal?: AbortSignal }): Promise<Channel[]>;
}

function extractDmIdFromReceipt(message: string): ChannelId | undefined {
  const match = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i.exec(message);
  if (!match) return undefined;
  try {
    return normalizeChannelId(match[0]);
  } catch {
    return undefined;
  }
}

export function createDmsActions(transport: BuzzTransport): DmsActions {
  return {
    async open(options): Promise<{ readonly dmId?: ChannelId; readonly receipt: PublishReceipt }> {
      const event = buildDmOpen(
        options.pubkeys,
        options.includeHistory !== undefined
          ? { includeHistory: options.includeHistory }
          : undefined,
      );
      const receipt = await transport.publishReceipt(
        event,
        options.signal ? { signal: options.signal } : undefined,
      );
      const dmId = extractDmIdFromReceipt(receipt.message);
      return {
        ...(dmId !== undefined ? { dmId } : {}),
        receipt,
      };
    },

    async addMembers(channelId, options): Promise<PublishReceipt> {
      if (options.history === "agents") {
        await transport.info.requireExtension(
          "buzz-dm-agents",
          options.signal ? { signal: options.signal } : undefined,
        );
      }
      const event = buildDmAddMember(
        channelId,
        options.pubkeys,
        options.history !== undefined ? { history: options.history } : undefined,
      );
      return transport.publishReceipt(
        event,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    hide(channelId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildDmHide(channelId),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async list(options): Promise<Channel[]> {
      const events = await transport.query(
        { kinds: [KIND.NIP29_GROUP_METADATA], "#t": ["dm"], limit: options?.limit ?? 200 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const dms: Channel[] = [];
      for (const ev of events) {
        const ch = decodeChannelMetadata(ev);
        if (ch && ch.type === "dm") dms.push(ch);
      }
      return dms;
    },
  };
}

export function dmsActions(transport: BuzzTransport): { readonly dms: DmsActions } {
  return { dms: createDmsActions(transport) };
}
