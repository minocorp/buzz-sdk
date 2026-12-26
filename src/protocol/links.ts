import { BuzzValidationError } from "../errors.js";
import { normalizeChannelId, normalizeEventId, normalizePubkey } from "./crypto.js";
import type { ChannelId, ChannelIdInput, EventIdHex, EventIdInput, PubkeyHex } from "./types.js";

export type BuzzLink =
  | Readonly<{ type: "message"; channelId: ChannelId; eventId: EventIdHex }>
  | Readonly<{ type: "channel"; channelId: ChannelId }>
  | Readonly<{ type: "repo"; ownerPubkey: PubkeyHex; repoId: string }>;

/** Parse a `buzz://message?...`, `buzz://channel?...`, or `buzz://repo?...` link. */
export function parseBuzzLink(input: string): BuzzLink {
  let url: URL;
  try {
    url = new URL(input.trim());
  } catch (err) {
    throw new BuzzValidationError(`Invalid Buzz link: ${input}`, { cause: err });
  }
  if (url.protocol !== "buzz:") {
    throw new BuzzValidationError(`Expected buzz:// scheme, got ${url.protocol}`);
  }
  const target = (url.hostname || url.pathname.replace(/^\/+/, "")).toLowerCase();

  if (target === "message") {
    const channel = url.searchParams.get("channel");
    const id = url.searchParams.get("id");
    if (!channel || !id) {
      throw new BuzzValidationError("buzz://message link requires channel and id query params");
    }
    return {
      type: "message",
      channelId: normalizeChannelId(channel, "channel"),
      eventId: normalizeEventId(id, "id"),
    };
  }

  if (target === "channel") {
    const id = url.searchParams.get("id") ?? url.searchParams.get("channel");
    if (!id) {
      throw new BuzzValidationError("buzz://channel link requires id query param");
    }
    return {
      type: "channel",
      channelId: normalizeChannelId(id, "id"),
    };
  }

  if (target === "repo") {
    const owner = url.searchParams.get("owner");
    const repo = url.searchParams.get("repo") ?? url.searchParams.get("id");
    if (!owner || !repo) {
      throw new BuzzValidationError("buzz://repo link requires owner and repo query params");
    }
    return {
      type: "repo",
      ownerPubkey: normalizePubkey(owner, "owner"),
      repoId: repo,
    };
  }

  throw new BuzzValidationError(`Unsupported buzz:// link type: ${target}`);
}

export function buildMessageLink(channelId: ChannelIdInput, eventId: EventIdInput): string {
  const ch = normalizeChannelId(channelId);
  const id = normalizeEventId(eventId);
  return `buzz://message?channel=${ch}&id=${id}`;
}

export function buildChannelLink(channelId: ChannelIdInput): string {
  return `buzz://channel?id=${normalizeChannelId(channelId)}`;
}
