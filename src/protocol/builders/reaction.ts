import { utf8ToBytes } from "@noble/hashes/utils";
import { BuzzValidationError } from "../../errors.js";
import { normalizeChannelId, normalizeEventId, normalizePubkey } from "../crypto.js";
import { KIND } from "../kinds.js";
import type {
  ChannelIdInput,
  CustomEmoji,
  EventIdInput,
  PubkeyInput,
  Tag,
  UnsignedEvent,
} from "../types.js";

export const MAX_CUSTOM_EMOJI_SHORTCODE_LEN = 64;
export const MAX_EMOJI_LEN = 64;

/** Normalize and validate a NIP-30 custom emoji shortcode (strips surrounding colons, lowercases). */
export function normalizeCustomEmojiShortcode(shortcode: string): string {
  const trimmed = shortcode.trim().replace(/^:+|:+$/g, "");
  if (trimmed.length === 0) {
    throw new BuzzValidationError("emoji shortcode must not be empty", { field: "shortcode" });
  }
  if (utf8ToBytes(trimmed).length > MAX_CUSTOM_EMOJI_SHORTCODE_LEN) {
    throw new BuzzValidationError(
      `emoji shortcode exceeds ${MAX_CUSTOM_EMOJI_SHORTCODE_LEN} bytes`,
      { field: "shortcode" },
    );
  }
  if (!/^[a-zA-Z0-9_-]+$/.test(trimmed)) {
    throw new BuzzValidationError(
      "emoji shortcode may only contain ASCII letters, digits, hyphens, and underscores",
      { field: "shortcode" },
    );
  }
  return trimmed.toLowerCase();
}

/** Validate a custom emoji image URL (`http(s)://`, <= 2048 bytes). */
export function checkCustomEmojiUrl(url: string): void {
  if (url.length === 0) {
    throw new BuzzValidationError("emoji image URL must not be empty", { field: "url" });
  }
  if (utf8ToBytes(url).length > 2048) {
    throw new BuzzValidationError("emoji image URL exceeds 2048 bytes", { field: "url" });
  }
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    throw new BuzzValidationError("emoji image URL must start with http:// or https://", {
      field: "url",
    });
  }
}

/** Build a NIP-25 reaction (`kind:7`). */
export function buildReaction(input: {
  readonly targetEventId: EventIdInput;
  readonly emoji: string;
  readonly channelId?: ChannelIdInput;
  readonly authorPubkey?: PubkeyInput;
}): UnsignedEvent {
  if (input.emoji.length === 0 || input.emoji.length > MAX_EMOJI_LEN) {
    throw new BuzzValidationError(`emoji must be 1..=${MAX_EMOJI_LEN} characters`, {
      field: "emoji",
    });
  }
  const tags: Tag[] = [["e", normalizeEventId(input.targetEventId, "targetEventId")]];
  if (input.authorPubkey !== undefined) {
    tags.push(["p", normalizePubkey(input.authorPubkey, "authorPubkey")]);
  }
  if (input.channelId !== undefined) {
    tags.push(["h", normalizeChannelId(input.channelId)]);
  }
  return { kind: KIND.REACTION, tags, content: input.emoji };
}

/** Build a NIP-25 + NIP-30 custom emoji reaction (`kind:7`). */
export function buildCustomEmojiReaction(input: {
  readonly targetEventId: EventIdInput;
  readonly emoji: CustomEmoji;
  readonly channelId?: ChannelIdInput;
  readonly authorPubkey?: PubkeyInput;
}): UnsignedEvent {
  const code = normalizeCustomEmojiShortcode(input.emoji.shortcode);
  checkCustomEmojiUrl(input.emoji.url);
  const tags: Tag[] = [
    ["e", normalizeEventId(input.targetEventId, "targetEventId")],
    ["emoji", code, input.emoji.url],
  ];
  if (input.authorPubkey !== undefined) {
    tags.push(["p", normalizePubkey(input.authorPubkey, "authorPubkey")]);
  }
  if (input.channelId !== undefined) {
    tags.push(["h", normalizeChannelId(input.channelId)]);
  }
  return { kind: KIND.REACTION, tags, content: `:${code}:` };
}

/** Build a reaction removal event (`kind:5`). */
export function buildRemoveReaction(reactionEventId: EventIdInput): UnsignedEvent {
  return {
    kind: KIND.DELETION,
    tags: [
      ["e", normalizeEventId(reactionEventId, "reactionEventId")],
      ["k", String(KIND.REACTION)],
    ],
    content: "",
  };
}

/** Build a NIP-CE custom emoji entry (`kind:30180`). */
export function buildEmojiEntry(shortcode: string, url: string): UnsignedEvent {
  const code = normalizeCustomEmojiShortcode(shortcode);
  checkCustomEmojiUrl(url);
  return {
    kind: KIND.EMOJI_ENTRY,
    tags: [
      ["d", code],
      ["emoji", code, url],
    ],
    content: code.replace(/[_-]/g, " "),
  };
}

/** Build a NIP-51/NIP-30 custom emoji set (`kind:30030`). */
export function buildCustomEmojiSet(
  emojis: readonly CustomEmoji[],
  dTag: string = "buzz",
): UnsignedEvent {
  const tags: Tag[] = [["d", dTag]];
  for (const emoji of emojis) {
    const code = normalizeCustomEmojiShortcode(emoji.shortcode);
    checkCustomEmojiUrl(emoji.url);
    tags.push(["emoji", code, emoji.url]);
  }
  return { kind: KIND.EMOJI_SET, tags, content: "" };
}
