import { BuzzValidationError } from "../errors.js";
import { normalizeChannelId, normalizeEventId } from "./crypto.js";
import { KIND } from "./kinds.js";
import type {
  BuzzQueryFilter,
  ChannelId,
  ChannelIdInput,
  ChannelWindowPage,
  EventIdHex,
  EventIdInput,
  Message,
  NostrEvent,
  PubkeyHex,
  ThreadSummary,
  ThreadWindowPage,
  WindowCursor,
} from "./types.js";

export interface ChannelWindowFilterOptions {
  readonly channelId: ChannelIdInput;
  readonly kinds?: readonly number[];
  readonly limit?: number;
  readonly includeSummaries?: boolean;
  readonly includeAux?: boolean;
  readonly cursor?: WindowCursor;
}

export interface ThreadWindowFilterOptions {
  readonly channelId: ChannelIdInput;
  readonly rootEventId: EventIdInput;
  readonly kinds?: readonly number[];
  readonly limit?: number;
  readonly includeAux?: boolean;
  readonly cursor?: WindowCursor;
}

/** Build a NIP-CW channel-mode filter for `POST /query`. */
export function buildChannelWindowFilter(options: ChannelWindowFilterOptions): BuzzQueryFilter {
  const channelId = normalizeChannelId(options.channelId);
  if (options.limit !== undefined && (options.limit < 1 || options.limit > 200)) {
    throw new BuzzValidationError("NIP-CW channel window limit must be between 1 and 200", {
      field: "limit",
    });
  }
  return {
    "#h": [channelId],
    top_level: true,
    ...(options.kinds !== undefined ? { kinds: [...options.kinds] } : {}),
    ...(options.limit !== undefined ? { limit: options.limit } : {}),
    ...(options.includeSummaries !== undefined
      ? { include_summaries: options.includeSummaries }
      : {}),
    ...(options.includeAux !== undefined ? { include_aux: options.includeAux } : {}),
    ...(options.cursor !== undefined
      ? {
          until: options.cursor.createdAt,
          before_id: normalizeEventId(options.cursor.id, "cursor.id"),
        }
      : {}),
  };
}

/** Build a NIP-CW thread-mode filter for `POST /query`. */
export function buildThreadWindowFilter(options: ThreadWindowFilterOptions): BuzzQueryFilter {
  const channelId = normalizeChannelId(options.channelId);
  const rootEventId = normalizeEventId(options.rootEventId, "rootEventId");
  if (options.limit !== undefined && (options.limit < 1 || options.limit > 200)) {
    throw new BuzzValidationError("NIP-CW thread window limit must be between 1 and 200", {
      field: "limit",
    });
  }
  return {
    "#h": [channelId],
    thread_root: rootEventId,
    ...(options.kinds !== undefined ? { kinds: [...options.kinds] } : {}),
    ...(options.limit !== undefined ? { limit: options.limit } : {}),
    ...(options.includeAux !== undefined ? { include_aux: options.includeAux } : {}),
    ...(options.cursor !== undefined
      ? {
          until: options.cursor.createdAt,
          before_id: normalizeEventId(options.cursor.id, "cursor.id"),
        }
      : {}),
  };
}

/** Decode a relay-signed `kind:39005` thread summary overlay. */
export function decodeThreadSummary(event: NostrEvent): ThreadSummary | undefined {
  if (event.kind !== KIND.THREAD_SUMMARY) return undefined;
  let rootEventId: EventIdHex | undefined;
  let channelId: ChannelId | undefined;
  for (const tag of event.tags) {
    if (tag[0] === "e" && tag[1] !== undefined) {
      try {
        rootEventId = normalizeEventId(tag[1]);
      } catch {
        return undefined;
      }
    } else if (tag[0] === "h" && tag[1] !== undefined) {
      try {
        channelId = normalizeChannelId(tag[1]);
      } catch {
        return undefined;
      }
    }
  }
  if (!rootEventId || !channelId) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(event.content);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const rec = parsed as Record<string, unknown>;
  const replyCount = typeof rec.reply_count === "number" ? rec.reply_count : 0;
  const descendantCount = typeof rec.descendant_count === "number" ? rec.descendant_count : 0;
  const lastReplyAt = typeof rec.last_reply_at === "number" ? rec.last_reply_at : null;
  const participants: PubkeyHex[] = Array.isArray(rec.participants)
    ? rec.participants.filter((p): p is PubkeyHex => typeof p === "string")
    : [];
  return {
    rootEventId,
    channelId,
    replyCount,
    descendantCount,
    lastReplyAt,
    participants,
    raw: event,
  };
}

function parseBoundsOverlay(
  event: NostrEvent,
): { readonly hasMore: boolean; readonly nextCursor: WindowCursor | null } | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(event.content);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const rec = parsed as Record<string, unknown>;
  const hasMore = rec.has_more === true;
  let nextCursor: WindowCursor | null = null;
  if (
    hasMore &&
    typeof rec.next_cursor === "object" &&
    rec.next_cursor !== null &&
    typeof (rec.next_cursor as Record<string, unknown>).created_at === "number" &&
    typeof (rec.next_cursor as Record<string, unknown>).id === "string"
  ) {
    const nc = rec.next_cursor as { created_at: number; id: string };
    nextCursor = {
      createdAt: nc.created_at,
      id: normalizeEventId(nc.id),
    };
  }
  return { hasMore, nextCursor };
}

const AUX_KINDS: ReadonlySet<number> = new Set([
  KIND.REACTION,
  KIND.DELETION,
  KIND.NIP29_DELETE_EVENT,
  KIND.STREAM_MESSAGE_EDIT,
]);

/** Partition a flat NIP-CW channel-mode response into rows, aux, thread summaries, and bounds. */
export function decodeChannelWindowResponse(
  events: readonly NostrEvent[],
  decodeRow: (event: NostrEvent) => Message,
): ChannelWindowPage {
  const messages: Message[] = [];
  const aux: NostrEvent[] = [];
  const threadSummaries = new Map<EventIdHex, ThreadSummary>();
  let boundsRaw: NostrEvent | undefined;
  let hasMore = false;
  let nextCursor: WindowCursor | null = null;

  for (const event of events) {
    if (event.kind === KIND.WINDOW_BOUNDS) {
      const parsed = parseBoundsOverlay(event);
      if (parsed !== undefined) {
        boundsRaw = event;
        hasMore = parsed.hasMore;
        nextCursor = parsed.nextCursor;
      }
    } else if (event.kind === KIND.THREAD_SUMMARY) {
      const summary = decodeThreadSummary(event);
      if (summary !== undefined) {
        threadSummaries.set(summary.rootEventId, summary);
      }
    } else if (AUX_KINDS.has(event.kind)) {
      aux.push(event);
    } else {
      messages.push(decodeRow(event));
    }
  }

  return {
    messages,
    aux,
    threadSummaries,
    hasMore,
    nextCursor,
    served: boundsRaw !== undefined,
    ...(boundsRaw !== undefined ? { boundsRaw } : {}),
  };
}

/** Partition a flat NIP-CW thread-mode response into replies, aux, and thread bounds. */
export function decodeThreadWindowResponse(
  events: readonly NostrEvent[],
  decodeRow: (event: NostrEvent) => Message,
): ThreadWindowPage {
  const replies: Message[] = [];
  const aux: NostrEvent[] = [];
  let boundsRaw: NostrEvent | undefined;
  let hasMore = false;
  let nextCursor: WindowCursor | null = null;

  for (const event of events) {
    if (event.kind === KIND.THREAD_WINDOW_BOUNDS) {
      const parsed = parseBoundsOverlay(event);
      if (parsed !== undefined) {
        boundsRaw = event;
        hasMore = parsed.hasMore;
        nextCursor = parsed.nextCursor;
      }
    } else if (AUX_KINDS.has(event.kind)) {
      aux.push(event);
    } else {
      replies.push(decodeRow(event));
    }
  }

  return {
    replies,
    aux,
    hasMore,
    nextCursor,
    served: boundsRaw !== undefined,
    ...(boundsRaw !== undefined ? { boundsRaw } : {}),
  };
}
