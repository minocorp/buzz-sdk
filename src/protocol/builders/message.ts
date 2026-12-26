import { utf8ToBytes } from "@noble/hashes/utils";
import { BuzzValidationError } from "../../errors.js";
import { normalizeChannelId, normalizeEventId, normalizePubkey, randomUuid } from "../crypto.js";
import { buildImetaTag } from "../imeta.js";
import { KIND } from "../kinds.js";
import { MENTION_CAP } from "../mentions.js";
import { buildThreadTags } from "../nip10.js";
import type {
  BlobDescriptor,
  ChannelIdInput,
  CustomEmoji,
  DiffMeta,
  EventIdInput,
  NostrEvent,
  PubkeyInput,
  Tag,
  ThreadRef,
  UnsignedEvent,
  VoteDirection,
} from "../types.js";
import { checkCustomEmojiUrl, normalizeCustomEmojiShortcode } from "./reaction.js";

export const MAX_MESSAGE_CONTENT_BYTES: number = 64 * 1024;

function assertContentSize(content: string, max: number = MAX_MESSAGE_CONTENT_BYTES): void {
  const got = utf8ToBytes(content).length;
  if (got > max) {
    throw new BuzzValidationError(`content exceeds maximum size of ${max} bytes (got ${got})`, {
      field: "content",
    });
  }
}

function appendMentions(mentions: readonly PubkeyInput[] | undefined, tags: Tag[]): void {
  if (mentions === undefined || mentions.length === 0) return;
  if (mentions.length > MENTION_CAP) {
    throw new BuzzValidationError(`too many mentions (max ${MENTION_CAP})`, {
      field: "mentions",
    });
  }
  const seen = new Set<string>();
  for (const m of mentions) {
    const pk = normalizePubkey(m, "mention");
    if (!seen.has(pk)) {
      seen.add(pk);
      tags.push(["p", pk]);
    }
  }
}

function appendAttachments(
  attachments: readonly (BlobDescriptor | Tag)[] | undefined,
  tags: Tag[],
): void {
  if (attachments === undefined) return;
  for (const item of attachments) {
    if (Array.isArray(item)) {
      tags.push([...item]);
    } else {
      tags.push(buildImetaTag(item as BlobDescriptor));
    }
  }
}

function appendCustomEmojis(emojis: readonly CustomEmoji[] | undefined, tags: Tag[]): void {
  if (emojis === undefined) return;
  for (const emoji of emojis) {
    const code = normalizeCustomEmojiShortcode(emoji.shortcode);
    checkCustomEmojiUrl(emoji.url);
    tags.push(["emoji", code, emoji.url]);
  }
}

export interface BuildMessageInput {
  readonly channelId: ChannelIdInput;
  readonly content: string;
  readonly kind?: number;
  readonly thread?: ThreadRef;
  readonly mentions?: readonly PubkeyInput[];
  readonly groupMentions?: readonly ChannelIdInput[];
  readonly broadcast?: boolean;
  readonly attachments?: readonly (BlobDescriptor | Tag)[];
  readonly customEmojis?: readonly CustomEmoji[];
  readonly extraTags?: readonly Tag[];
  readonly nowMs?: number;
}

/** Build a stream message (`kind:9` by default, or `40002`, `45001`, `45003`). */
export function buildMessage(input: BuildMessageInput): UnsignedEvent {
  assertContentSize(input.content);
  const channelId = normalizeChannelId(input.channelId);
  const tags: Tag[] = [["h", channelId]];

  if (input.thread !== undefined) {
    tags.push(...buildThreadTags(input.thread));
  }
  appendMentions(input.mentions, tags);
  if (input.groupMentions !== undefined) {
    for (const gid of input.groupMentions) {
      tags.push(["g", normalizeChannelId(gid, "groupMention")]);
    }
  }
  if (input.broadcast === true) {
    tags.push(["broadcast", "1"]);
  }
  appendAttachments(input.attachments, tags);
  appendCustomEmojis(input.customEmojis, tags);
  if (input.extraTags !== undefined) {
    for (const extra of input.extraTags) tags.push([...extra]);
  }

  const nowMs = input.nowMs ?? Date.now();
  const created_at = Math.floor(nowMs / 1000);
  const subsec = nowMs % 1000;
  tags.push(["ms", String(subsec)]);

  return {
    kind: input.kind ?? KIND.STREAM_MESSAGE,
    created_at,
    tags,
    content: input.content,
  };
}

export function buildForumPost(input: Omit<BuildMessageInput, "kind" | "thread">): UnsignedEvent {
  return buildMessage({ ...input, kind: KIND.FORUM_POST });
}

export function buildForumComment(
  input: Omit<BuildMessageInput, "kind"> & { readonly thread: ThreadRef },
): UnsignedEvent {
  return buildMessage({ ...input, kind: KIND.FORUM_COMMENT });
}

/** Build a code diff message (`kind:40008`). */
export function buildDiffMessage(input: {
  readonly channelId: ChannelIdInput;
  readonly diff: string;
  readonly meta: DiffMeta;
  readonly thread?: ThreadRef;
  readonly mentions?: readonly PubkeyInput[];
}): UnsignedEvent {
  assertContentSize(input.diff);
  const { meta } = input;
  if (!meta.repoUrl.startsWith("http://") && !meta.repoUrl.startsWith("https://")) {
    throw new BuzzValidationError("diff repoUrl must start with http:// or https://", {
      field: "meta.repoUrl",
    });
  }
  if (meta.commitSha.length < 7 || !/^[0-9a-fA-F]+$/.test(meta.commitSha)) {
    throw new BuzzValidationError("diff commitSha must be at least 7 hex characters", {
      field: "meta.commitSha",
    });
  }
  if (
    meta.parentCommit !== undefined &&
    (meta.parentCommit.length < 7 || !/^[0-9a-fA-F]+$/.test(meta.parentCommit))
  ) {
    throw new BuzzValidationError("diff parentCommit must be at least 7 hex characters", {
      field: "meta.parentCommit",
    });
  }
  if (meta.prNumber !== undefined && (!Number.isInteger(meta.prNumber) || meta.prNumber <= 0)) {
    throw new BuzzValidationError("diff prNumber must be a positive integer", {
      field: "meta.prNumber",
    });
  }

  const tags: Tag[] = [
    ["h", normalizeChannelId(input.channelId)],
    ["repo", meta.repoUrl],
    ["commit", meta.commitSha.toLowerCase()],
  ];
  if (meta.filePath !== undefined) tags.push(["file", meta.filePath]);
  if (meta.parentCommit !== undefined)
    tags.push(["parent-commit", meta.parentCommit.toLowerCase()]);
  if (meta.branch !== undefined) tags.push(["branch", meta.branch[0], meta.branch[1]]);
  if (meta.prNumber !== undefined) tags.push(["pr", String(meta.prNumber)]);
  if (meta.language !== undefined) tags.push(["lang", meta.language]);
  if (meta.description !== undefined) tags.push(["description", meta.description]);
  if (meta.truncated === true) tags.push(["truncated", "true"]);
  if (meta.altText !== undefined) tags.push(["alt", meta.altText]);
  if (input.thread !== undefined) tags.push(...buildThreadTags(input.thread));
  appendMentions(input.mentions, tags);

  return {
    kind: KIND.STREAM_MESSAGE_DIFF,
    tags,
    content: input.diff,
  };
}

/** Build a stream message edit (`kind:40003`). */
export function buildEditMessage(input: {
  readonly channelId: ChannelIdInput;
  readonly targetEventId: EventIdInput;
  readonly content: string;
  readonly attachments?: readonly (BlobDescriptor | Tag)[];
  readonly customEmojis?: readonly CustomEmoji[];
  readonly extraTags?: readonly Tag[];
}): UnsignedEvent {
  assertContentSize(input.content);
  const tags: Tag[] = [
    ["h", normalizeChannelId(input.channelId)],
    ["e", normalizeEventId(input.targetEventId, "targetEventId")],
  ];
  appendAttachments(input.attachments, tags);
  appendCustomEmojis(input.customEmojis, tags);
  if (input.extraTags !== undefined) {
    for (const extra of input.extraTags) tags.push([...extra]);
  }
  return {
    kind: KIND.STREAM_MESSAGE_EDIT,
    tags,
    content: input.content,
  };
}

/** Build a message deletion (`kind:5` self-delete or `kind:9005` channel admin delete). */
export function buildDeleteMessage(input: {
  readonly targetEventId: EventIdInput;
  readonly channelId?: ChannelIdInput;
  readonly adminDelete?: boolean;
  readonly reason?: string;
  readonly targetKind?: number;
}): UnsignedEvent {
  const target = normalizeEventId(input.targetEventId, "targetEventId");
  const tags: Tag[] = [];
  if (input.channelId !== undefined) {
    tags.push(["h", normalizeChannelId(input.channelId)]);
  } else if (input.adminDelete === true) {
    throw new BuzzValidationError("channelId is required for kind:9005 admin delete", {
      field: "channelId",
    });
  }
  tags.push(["e", target]);
  if (input.targetKind !== undefined) {
    tags.push(["k", String(input.targetKind)]);
  }
  return {
    kind: input.adminDelete === true ? KIND.NIP29_DELETE_EVENT : KIND.DELETION,
    tags,
    content: input.reason ?? "",
  };
}

/** Build a forum vote (`kind:45002`). */
export function buildVote(input: {
  readonly channelId: ChannelIdInput;
  readonly postId: EventIdInput;
  readonly direction: VoteDirection;
}): UnsignedEvent {
  return {
    kind: KIND.FORUM_VOTE,
    tags: [
      ["h", normalizeChannelId(input.channelId)],
      ["e", normalizeEventId(input.postId, "postId")],
    ],
    content: input.direction === "up" ? "+" : "-",
  };
}

/** Build a NIP-PM pin (`kind:40010`) or unpin (`kind:40011`) message event. */
export function buildPinMessage(input: {
  readonly channelId: ChannelIdInput;
  readonly messageId: EventIdInput;
  readonly unpin?: boolean;
}): UnsignedEvent {
  return {
    kind: input.unpin === true ? KIND.UNPIN_MESSAGE : KIND.PIN_MESSAGE,
    tags: [
      ["h", normalizeChannelId(input.channelId)],
      ["e", normalizeEventId(input.messageId, "messageId")],
    ],
    content: "",
  };
}

export type ReportCategory =
  "nudity" | "malware" | "profanity" | "illegal" | "spam" | "impersonation" | "other";

/** Build a NIP-56 report (`kind:1984`). */
export function buildReport(input: {
  readonly targetPubkey: PubkeyInput;
  readonly targetEventId?: EventIdInput;
  readonly channelId?: ChannelIdInput;
  readonly category: ReportCategory;
  readonly reason?: string;
}): UnsignedEvent {
  const tags: Tag[] = [["p", normalizePubkey(input.targetPubkey, "targetPubkey"), input.category]];
  if (input.targetEventId !== undefined) {
    tags.push(["e", normalizeEventId(input.targetEventId, "targetEventId"), input.category]);
  }
  if (input.channelId !== undefined) {
    tags.push(["h", normalizeChannelId(input.channelId)]);
  }
  return {
    kind: KIND.REPORT,
    tags,
    content: input.reason ?? "",
  };
}

/** Build a NIP-SL send-later schedule instruction (`kind:30360`) wrapping a pre-signed message event. */
export function buildScheduleInstruction(input: {
  readonly id?: string;
  readonly notBefore: number;
  readonly signedMessage: NostrEvent;
}): UnsignedEvent {
  if (!Number.isInteger(input.notBefore) || input.notBefore <= 0) {
    throw new BuzzValidationError("notBefore must be a positive unix timestamp in seconds", {
      field: "notBefore",
    });
  }
  const d = input.id ?? randomUuid();
  return {
    kind: KIND.SCHEDULE_INSTRUCTION,
    tags: [
      ["d", d],
      ["not_before", String(input.notBefore)],
    ],
    content: JSON.stringify(input.signedMessage),
  };
}

/** Build a NIP-SL cancel instruction (`kind:30360` with empty content). */
export function buildCancelScheduleInstruction(id: string): UnsignedEvent {
  if (id.trim().length === 0) {
    throw new BuzzValidationError("schedule id must not be empty", { field: "id" });
  }
  return {
    kind: KIND.SCHEDULE_INSTRUCTION,
    tags: [["d", id]],
    content: "",
  };
}
