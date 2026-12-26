import { BuzzValidationError } from "../errors.js";
import { normalizeChannelId, normalizeEventId, randomUuid } from "./crypto.js";
import { KIND } from "./kinds.js";
import type {
  BuzzQueryFilter,
  ChannelId,
  ChannelIdInput,
  EventIdHex,
  EventIdInput,
  NostrEvent,
  PubkeyHex,
  Tag,
  UnsignedEvent,
} from "./types.js";

export interface ArtifactInput {
  readonly id?: string;
  readonly channelId: ChannelIdInput;
  readonly type: string;
  readonly title?: string;
  readonly content: string;
  readonly threadRootId?: EventIdInput;
  readonly tags?: readonly Tag[];
}

export interface Artifact {
  readonly id: string;
  readonly eventId: EventIdHex;
  readonly channelId: ChannelId;
  readonly authorPubkey: PubkeyHex;
  readonly type: string;
  readonly title?: string;
  readonly content: string;
  readonly threadRootId?: EventIdHex;
  readonly createdAt: number;
  readonly raw: NostrEvent;
}

export interface ArtifactQueryOptions {
  readonly mode?: "current" | "history" | "head" | "incremental" | "summary";
  readonly channelId?: ChannelIdInput;
  readonly ids?: readonly string[];
  readonly type?: string;
  readonly types?: readonly string[];
  readonly threadRootId?: EventIdInput;
  readonly since?: number;
  readonly until?: number;
  readonly limit?: number;
  readonly offset?: number;
  readonly extra?: Readonly<Record<string, unknown>>;
}

/** Build a NIP-AR `kind:45010` channel artifact snapshot event. */
export function buildArtifact(input: ArtifactInput): UnsignedEvent {
  const channelId = normalizeChannelId(input.channelId);
  const id = input.id !== undefined ? normalizeChannelId(input.id, "id") : randomUuid();
  const type = input.type.trim();
  if (type.length === 0) {
    throw new BuzzValidationError("Artifact type must not be empty", { field: "type" });
  }
  const tags: Tag[] = [
    ["ar", "1"],
    ["d", id],
    ["h", channelId],
    ["type", type],
  ];
  if (input.title !== undefined) {
    tags.push(["title", input.title]);
  }
  if (input.threadRootId !== undefined) {
    tags.push(["e", normalizeEventId(input.threadRootId, "threadRootId"), "", "root"]);
  }
  if (input.tags !== undefined) {
    for (const extra of input.tags) tags.push([...extra]);
  }
  return {
    kind: KIND.ARTIFACT,
    tags,
    content: input.content,
  };
}

/** Build a NIP-AR `kind:45011` artifact removal event. */
export function buildArtifactRemoval(input: {
  readonly id: string;
  readonly channelId: ChannelIdInput;
  readonly reason?: string;
}): UnsignedEvent {
  const id = normalizeChannelId(input.id, "id");
  const channelId = normalizeChannelId(input.channelId);
  return {
    kind: KIND.ARTIFACT_REMOVAL,
    tags: [
      ["ar", "1"],
      ["d", id],
      ["h", channelId],
    ],
    content: input.reason ?? "",
  };
}

/** Build a NIP-AR extended filter for `POST /query` or `POST /count`. */
export function buildArtifactQueryFilter(options: ArtifactQueryOptions): BuzzQueryFilter {
  const filter: Record<string, unknown> = {
    kinds: [KIND.ARTIFACT],
    artifact: options.mode ?? "current",
  };
  if (options.channelId !== undefined) {
    filter["#h"] = [normalizeChannelId(options.channelId)];
  }
  if (options.ids !== undefined && options.ids.length > 0) {
    filter["#d"] = options.ids.map((id) => normalizeChannelId(id, "id"));
  }
  if (options.type !== undefined) {
    filter["#type"] = [options.type];
  } else if (options.types !== undefined && options.types.length > 0) {
    filter["#type"] = [...options.types];
  }
  if (options.threadRootId !== undefined) {
    filter["#e"] = [normalizeEventId(options.threadRootId, "threadRootId")];
  }
  if (options.since !== undefined) filter.since = options.since;
  if (options.until !== undefined) filter.until = options.until;
  if (options.limit !== undefined) filter.limit = options.limit;
  if (options.offset !== undefined) filter.offset = options.offset;
  if (options.extra !== undefined) {
    Object.assign(filter, options.extra);
  }
  return filter as BuzzQueryFilter;
}

/** Decode a `kind:45010` event into a typed `Artifact`. */
export function decodeArtifact(event: NostrEvent): Artifact | undefined {
  if (event.kind !== KIND.ARTIFACT) return undefined;
  let id: string | undefined;
  let channelId: ChannelId | undefined;
  let type: string | undefined;
  let title: string | undefined;
  let threadRootId: EventIdHex | undefined;

  for (const tag of event.tags) {
    if (tag[0] === "d" && tag[1] !== undefined) id = tag[1];
    else if (tag[0] === "h" && tag[1] !== undefined) {
      try {
        channelId = normalizeChannelId(tag[1]);
      } catch {
        return undefined;
      }
    } else if (tag[0] === "type" && tag[1] !== undefined) type = tag[1];
    else if (tag[0] === "title" && tag[1] !== undefined) title = tag[1];
    else if (tag[0] === "e" && tag[1] !== undefined && tag[3] === "root") {
      try {
        threadRootId = normalizeEventId(tag[1]);
      } catch {
        // Ignore malformed
      }
    }
  }
  if (!id || !channelId || !type) return undefined;
  return {
    id,
    eventId: event.id,
    channelId,
    authorPubkey: event.pubkey,
    type,
    ...(title !== undefined ? { title } : {}),
    content: event.content,
    ...(threadRootId !== undefined ? { threadRootId } : {}),
    createdAt: event.created_at,
    raw: event,
  };
}
