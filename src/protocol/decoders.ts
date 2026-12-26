import { normalizeChannelId, normalizeEventId, normalizePubkey } from "./crypto.js";
import { extractMediaAttachments } from "./imeta.js";
import { KIND } from "./kinds.js";
import { parseThreadMarkers, resolveThread } from "./nip10.js";
import type {
  BatchMembersResult,
  CanvasDocument,
  Channel,
  ChannelId,
  ChannelJoinRole,
  ChannelMember,
  ChannelType,
  ChannelVisibility,
  CustomEmoji,
  EventIdHex,
  MemberRole,
  Message,
  NostrEvent,
  PubkeyHex,
  PublishReceipt,
  ReactionSummary,
  UserProfile,
} from "./types.js";

function firstTagValue(event: NostrEvent, name: string): string | undefined {
  for (const tag of event.tags) {
    if (tag[0] === name && tag[1] !== undefined) return tag[1];
  }
  return undefined;
}

function hasBareFlag(event: NostrEvent, name: string): boolean {
  return event.tags.some((t) => t[0] === name);
}

/** Extract the canonical channel UUID from an event's `#h` (or `#d` for 39000–39003) tag. */
export function extractChannelId(event: NostrEvent): ChannelId | undefined {
  const raw =
    firstTagValue(event, "h") ??
    (event.kind >= 39_000 && event.kind <= 39_003 ? firstTagValue(event, "d") : undefined);
  if (raw === undefined) return undefined;
  try {
    return normalizeChannelId(raw);
  } catch {
    return undefined;
  }
}

/** Decode any chat/forum/diff NostrEvent into a forward-compatible `Message`. */
export function decodeMessage(event: NostrEvent): Message {
  const channelId = extractChannelId(event);
  const markers = parseThreadMarkers(event.tags);
  const thread = resolveThread(markers);
  const mentions: PubkeyHex[] = [];
  const seenMentions = new Set<string>();
  const groupMentions: ChannelId[] = [];
  const customEmojis: CustomEmoji[] = [];
  let subsecMs: number | undefined;
  let broadcast = false;

  for (const tag of event.tags) {
    if (tag[0] === "p" && tag[1] !== undefined) {
      try {
        const pk = normalizePubkey(tag[1]);
        if (!seenMentions.has(pk)) {
          seenMentions.add(pk);
          mentions.push(pk);
        }
      } catch {
        // Ignore malformed p tag on read (forward-compatible)
      }
    } else if (tag[0] === "g" && tag[1] !== undefined) {
      try {
        groupMentions.push(normalizeChannelId(tag[1]));
      } catch {
        // Ignore malformed g tag on read
      }
    } else if (tag[0] === "emoji" && tag[1] !== undefined && tag[2] !== undefined) {
      customEmojis.push({ shortcode: tag[1], url: tag[2] });
    } else if (tag[0] === "ms" && tag[1] !== undefined) {
      const parsed = Number.parseInt(tag[1], 10);
      if (Number.isInteger(parsed) && parsed >= 0 && parsed < 1000) subsecMs = parsed;
    } else if (tag[0] === "broadcast" && tag[1] === "1") {
      broadcast = true;
    }
  }

  return {
    id: event.id,
    ...(channelId !== undefined ? { channelId } : {}),
    authorPubkey: event.pubkey,
    kind: event.kind,
    content: event.content,
    createdAt: event.created_at,
    ...(subsecMs !== undefined ? { subsecMs } : {}),
    broadcast,
    ...(thread !== undefined ? { thread } : {}),
    mentions,
    groupMentions,
    attachments: extractMediaAttachments(event.tags),
    customEmojis,
    raw: event,
  };
}

/** Decode a relay-signed NIP-29 `kind:39000` group metadata event into a `Channel`. */
export function decodeChannelMetadata(event: NostrEvent): Channel | undefined {
  if (event.kind !== KIND.NIP29_GROUP_METADATA) return undefined;
  const id = extractChannelId(event);
  if (id === undefined) return undefined;

  const name = firstTagValue(event, "name") ?? id;
  const description = firstTagValue(event, "about");
  const topic = firstTagValue(event, "topic");
  const purpose = firstTagValue(event, "purpose");
  const isPrivate = hasBareFlag(event, "private");
  const visibility: ChannelVisibility = isPrivate ? "private" : "open";
  const rawJoinRole = firstTagValue(event, "join_role");
  const joinRole: ChannelJoinRole = rawJoinRole === "guest" ? "guest" : "member";
  const unlisted = hasBareFlag(event, "unlisted");
  const adminAdds = hasBareFlag(event, "admin_adds");
  const hidden = hasBareFlag(event, "hidden");
  const autoJoin = hasBareFlag(event, "auto_join");
  const archived = hasBareFlag(event, "archived") || firstTagValue(event, "archived") === "true";

  let ttlSeconds: number | undefined;
  const rawTtl = firstTagValue(event, "ttl");
  if (rawTtl !== undefined) {
    const n = Number.parseInt(rawTtl, 10);
    if (Number.isInteger(n) && n > 0) ttlSeconds = n;
  }

  let creator: PubkeyHex | undefined;
  const rawCreator = firstTagValue(event, "P");
  if (rawCreator !== undefined) {
    try {
      creator = normalizePubkey(rawCreator);
    } catch {
      // Ignore malformed creator tag
    }
  }

  let createdAt = event.created_at;
  const rawCreated = firstTagValue(event, "created_at");
  if (rawCreated !== undefined) {
    const n = Number.parseInt(rawCreated, 10);
    if (Number.isInteger(n) && n > 0) createdAt = n;
  }

  let type: ChannelType = "stream";
  const labels: string[] = [];
  for (const tag of event.tags) {
    if (tag[0] === "t" && tag[1] !== undefined) {
      if (
        tag[1] === "stream" ||
        tag[1] === "forum" ||
        tag[1] === "dm" ||
        tag[1] === "group" ||
        tag[1] === "system"
      ) {
        type = tag[1];
      } else {
        labels.push(tag[1]);
      }
    }
  }

  return {
    id,
    name,
    ...(description !== undefined ? { description } : {}),
    ...(topic !== undefined ? { topic } : {}),
    ...(purpose !== undefined ? { purpose } : {}),
    type,
    visibility,
    joinRole,
    unlisted,
    adminAdds,
    hidden,
    autoJoin,
    archived,
    ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
    ...(creator !== undefined ? { creator } : {}),
    createdAt,
    updatedAt: event.created_at,
    labels,
    raw: event,
  };
}

/** Decode a relay-signed `kind:39002` (or `kind:39001`) member/admin roster event. */
export function decodeChannelMembers(event: NostrEvent): ChannelMember[] {
  const members: ChannelMember[] = [];
  for (const tag of event.tags) {
    if (tag[0] === "p" && tag[1] !== undefined) {
      try {
        const pubkey = normalizePubkey(tag[1]);
        const role: MemberRole = tag[2] ?? "member";
        members.push({ pubkey, role });
      } catch {
        // Ignore malformed roster entry
      }
    }
  }
  return members;
}

/** Parse a NIP-29 batch `kind:9000` OK receipt (`members: {...}`) into a structured result. */
export function parseBatchMembersResult(receipt: PublishReceipt): BatchMembersResult {
  const prefix = "members:";
  const idx = receipt.message.indexOf(prefix);
  if (idx !== -1) {
    try {
      const parsed = JSON.parse(receipt.message.slice(idx + prefix.length).trim()) as Record<
        string,
        unknown
      >;
      const toPubkeys = (v: unknown): PubkeyHex[] =>
        Array.isArray(v) ? v.filter((x): x is PubkeyHex => typeof x === "string") : [];
      const rejected = Array.isArray(parsed.rejected)
        ? parsed.rejected
            .filter(
              (r): r is { reason: string; pubkeys: unknown } =>
                typeof r === "object" &&
                r !== null &&
                typeof (r as { reason?: unknown }).reason === "string",
            )
            .map((r) => ({ reason: r.reason, pubkeys: toPubkeys(r.pubkeys) }))
        : [];
      return {
        added: toPubkeys(parsed.added),
        updated: toPubkeys(parsed.updated),
        alreadyMember: toPubkeys(parsed.already_member),
        rejected,
        receipt,
      };
    } catch {
      // Fall through to empty summary
    }
  }
  return {
    added: [],
    updated: [],
    alreadyMember: [],
    rejected: [],
    receipt,
  };
}

/** Decode a `kind:0` profile event, optionally merged with a relay-signed `kind:30382` verified profile. */
export function decodeUserProfile(event: NostrEvent, verified?: NostrEvent): UserProfile {
  let rec: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(event.content);
    if (typeof parsed === "object" && parsed !== null) {
      rec = parsed as Record<string, unknown>;
    }
  } catch {
    // Forward-compatible: malformed JSON content still yields minimal profile
  }
  const str = (k: string): string | undefined => (typeof rec[k] === "string" ? rec[k] : undefined);
  const name = str("name");
  const displayName = str("display_name");
  const about = str("about");
  const picture = str("picture");
  const nip05 = str("nip05");

  let verifiedName: string | undefined;
  let verifiedAt: number | undefined;
  if (verified !== undefined && verified.kind === KIND.VERIFIED_PROFILE) {
    verifiedAt = verified.created_at;
    verifiedName = firstTagValue(verified, "display_name") ?? firstTagValue(verified, "name");
    if (verifiedName === undefined && verified.content.length > 0) {
      try {
        const vp = JSON.parse(verified.content) as Record<string, unknown>;
        if (typeof vp.display_name === "string") verifiedName = vp.display_name;
        else if (typeof vp.name === "string") verifiedName = vp.name;
      } catch {
        // ignore
      }
    }
  }

  return {
    pubkey: event.pubkey,
    ...(name !== undefined ? { name } : {}),
    ...(displayName !== undefined ? { displayName } : {}),
    ...(about !== undefined ? { about } : {}),
    ...(picture !== undefined ? { picture } : {}),
    ...(nip05 !== undefined ? { nip05 } : {}),
    ...(verifiedName !== undefined ? { verifiedName } : {}),
    ...(verifiedAt !== undefined ? { verifiedAt } : {}),
    updatedAt: event.created_at,
    raw: event,
    ...(verified !== undefined ? { verifiedRaw: verified } : {}),
  };
}

/** Aggregate `kind:7` reaction events (minus any deleted IDs) into `ReactionSummary[]`. */
export function aggregateReactions(
  events: readonly NostrEvent[],
  deletedIds?: ReadonlySet<string>,
): ReactionSummary[] {
  const byEmoji = new Map<string, { pubkeys: Set<PubkeyHex>; customEmoji?: CustomEmoji }>();
  for (const event of events) {
    if (event.kind !== KIND.REACTION) continue;
    if (deletedIds?.has(event.id)) continue;
    const emoji = event.content || "+";
    let entry = byEmoji.get(emoji);
    if (!entry) {
      entry = { pubkeys: new Set<PubkeyHex>() };
      byEmoji.set(emoji, entry);
    }
    entry.pubkeys.add(event.pubkey);
    if (entry.customEmoji === undefined) {
      for (const tag of event.tags) {
        if (tag[0] === "emoji" && tag[1] !== undefined && tag[2] !== undefined) {
          entry.customEmoji = { shortcode: tag[1], url: tag[2] };
          break;
        }
      }
    }
  }
  const out: ReactionSummary[] = [];
  for (const [emoji, entry] of byEmoji) {
    const pubkeys = [...entry.pubkeys];
    out.push({
      emoji,
      count: pubkeys.length,
      pubkeys,
      ...(entry.customEmoji !== undefined ? { customEmoji: entry.customEmoji } : {}),
    });
  }
  return out;
}

/** Decode a `kind:40100` canvas revision event. */
export function decodeCanvasDocument(event: NostrEvent): CanvasDocument | undefined {
  if (event.kind !== KIND.CANVAS) return undefined;
  const channelId = extractChannelId(event);
  if (channelId === undefined) return undefined;
  let prevEventId: EventIdHex | undefined;
  const rawPrev = firstTagValue(event, "prev");
  if (rawPrev !== undefined) {
    try {
      prevEventId = normalizeEventId(rawPrev);
    } catch {
      // Ignore malformed prev tag
    }
  }
  return {
    channelId,
    eventId: event.id,
    content: event.content,
    authorPubkey: event.pubkey,
    updatedAt: event.created_at,
    ...(prevEventId !== undefined ? { prevEventId } : {}),
    raw: event,
  };
}
