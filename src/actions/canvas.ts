import { buildSetCanvas } from "../protocol/builders/canvas.js";
import { normalizeChannelId, normalizeEventId } from "../protocol/crypto.js";
import { decodeCanvasDocument } from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import type {
  CanvasDocument,
  ChannelIdInput,
  EventIdInput,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface CanvasActions {
  get(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<CanvasDocument | null>;
  set(
    channelId: ChannelIdInput,
    options: {
      readonly content: string;
      readonly expectedEventId?: EventIdInput;
      readonly headCreatedAt?: number;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishReceipt>;
  history(
    channelId: ChannelIdInput,
    options?: { readonly limit?: number; readonly signal?: AbortSignal },
  ): Promise<CanvasDocument[]>;
  restore(
    channelId: ChannelIdInput,
    revisionEventId: EventIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
}

export function createCanvasActions(transport: BuzzTransport): CanvasActions {
  return {
    async get(channelId, options): Promise<CanvasDocument | null> {
      const revs = await this.history(channelId, {
        limit: 1,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
      return revs[0] ?? null;
    },

    async set(channelId, options): Promise<PublishReceipt> {
      const event = buildSetCanvas({
        channelId,
        content: options.content,
        ...(options.expectedEventId !== undefined
          ? { expectedEventId: options.expectedEventId }
          : {}),
        ...(options.headCreatedAt !== undefined ? { headCreatedAt: options.headCreatedAt } : {}),
      });
      return transport.publishReceipt(
        event,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async history(channelId, options): Promise<CanvasDocument[]> {
      const id = normalizeChannelId(channelId);
      const events = await transport.query(
        { kinds: [KIND.CANVAS], "#h": [id], limit: options?.limit ?? 50 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const docs: CanvasDocument[] = [];
      for (const ev of events) {
        const doc = decodeCanvasDocument(ev);
        if (doc !== undefined) docs.push(doc);
      }
      return docs.sort((a, b) => b.updatedAt - a.updatedAt || b.eventId.localeCompare(a.eventId));
    },

    async restore(channelId, revisionEventId, options): Promise<PublishReceipt> {
      const targetId = normalizeEventId(revisionEventId, "revisionEventId");
      const [current, targetEvents] = await Promise.all([
        this.get(channelId, options),
        transport.query(
          { ids: [targetId], limit: 1 },
          options?.signal ? { signal: options.signal } : undefined,
        ),
      ]);
      const target = targetEvents[0] ? decodeCanvasDocument(targetEvents[0]) : undefined;
      if (!target) {
        throw new Error(`Canvas revision ${targetId} not found`);
      }
      return this.set(channelId, {
        content: target.content,
        ...(current !== null
          ? { expectedEventId: current.eventId, headCreatedAt: current.updatedAt }
          : {}),
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },
  };
}

export function canvasActions(transport: BuzzTransport): { readonly canvas: CanvasActions } {
  return { canvas: createCanvasActions(transport) };
}
