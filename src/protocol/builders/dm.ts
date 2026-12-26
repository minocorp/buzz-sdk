import { BuzzValidationError } from "../../errors.js";
import { normalizeChannelId, normalizePubkey } from "../crypto.js";
import { KIND } from "../kinds.js";
import type {
  ChannelIdInput,
  DirectMessageHistory,
  PubkeyInput,
  Tag,
  UnsignedEvent,
} from "../types.js";

/** Build a DM open event (`kind:41010`). */
export function buildDmOpen(
  pubkeys: readonly PubkeyInput[],
  options?: { readonly includeHistory?: boolean },
): UnsignedEvent {
  if (pubkeys.length === 0) {
    throw new BuzzValidationError("dmOpen requires at least one participant pubkey", {
      field: "pubkeys",
    });
  }
  const seen = new Set<string>();
  const tags: Tag[] = [];
  for (const pk of pubkeys) {
    const normalized = normalizePubkey(pk, "pubkey");
    if (!seen.has(normalized)) {
      seen.add(normalized);
      tags.push(["p", normalized]);
    }
  }
  if (options?.includeHistory !== undefined) {
    tags.push(["history", options.includeHistory ? "include" : "new"]);
  }
  return { kind: KIND.DM_OPEN, tags, content: "" };
}

/** Build a DM add-member event (`kind:41011`). */
export function buildDmAddMember(
  channelId: ChannelIdInput,
  pubkeys: readonly PubkeyInput[],
  options?: { readonly history?: DirectMessageHistory },
): UnsignedEvent {
  if (pubkeys.length === 0) {
    throw new BuzzValidationError("dmAddMember requires at least one pubkey", {
      field: "pubkeys",
    });
  }
  const tags: Tag[] = [["h", normalizeChannelId(channelId)]];
  const seen = new Set<string>();
  for (const pk of pubkeys) {
    const normalized = normalizePubkey(pk, "pubkey");
    if (!seen.has(normalized)) {
      seen.add(normalized);
      tags.push(["p", normalized]);
    }
  }
  if (options?.history !== undefined) {
    const mode =
      options.history === true ? "include" : options.history === false ? "new" : options.history;
    tags.push(["history", mode]);
  }
  return { kind: KIND.DM_ADD_MEMBER, tags, content: "" };
}

/** Build a DM hide event (`kind:41012`). */
export function buildDmHide(channelId: ChannelIdInput): UnsignedEvent {
  return {
    kind: KIND.DM_HIDE,
    tags: [["h", normalizeChannelId(channelId)]],
    content: "",
  };
}
