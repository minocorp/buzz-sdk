import { BuzzValidationError } from "../../errors.js";
import { normalizeChannelId, normalizeEventId, normalizePubkey, randomUuid } from "../crypto.js";
import { KIND } from "../kinds.js";
import type { ChannelIdInput, EventIdInput, PubkeyInput, Tag, UnsignedEvent } from "../types.js";

export interface ProfileInput {
  readonly name?: string;
  readonly displayName?: string;
  readonly about?: string;
  readonly picture?: string;
  readonly nip05?: string;
  readonly extra?: Readonly<Record<string, unknown>>;
}

/** Build a NIP-01 user profile metadata event (`kind:0`). */
export function buildProfile(input: ProfileInput): UnsignedEvent {
  const payload: Record<string, unknown> = { ...(input.extra ?? {}) };
  if (input.name !== undefined) payload.name = input.name;
  if (input.displayName !== undefined) payload.display_name = input.displayName;
  if (input.about !== undefined) payload.about = input.about;
  if (input.picture !== undefined) payload.picture = input.picture;
  if (input.nip05 !== undefined) payload.nip05 = input.nip05;
  return {
    kind: KIND.PROFILE,
    tags: [],
    content: JSON.stringify(payload),
  };
}

/** Build a NIP-02 contact list (`kind:3`). */
export function buildContactList(
  contacts: readonly Readonly<{ pubkey: PubkeyInput; relay?: string; petname?: string }>[],
): UnsignedEvent {
  const tags: Tag[] = contacts.map((c) => {
    const pk = normalizePubkey(c.pubkey, "contact.pubkey");
    if (c.petname !== undefined) return ["p", pk, c.relay ?? "", c.petname];
    if (c.relay !== undefined) return ["p", pk, c.relay];
    return ["p", pk];
  });
  return { kind: KIND.CONTACT_LIST, tags, content: "" };
}

/** Build a NIP-38 user status event (`kind:30315`). */
export function buildUserStatus(input: {
  readonly text: string;
  readonly emoji?: string;
  readonly dTag?: string;
  readonly expiresAt?: number;
}): UnsignedEvent {
  const tags: Tag[] = [["d", input.dTag ?? "general"]];
  if (input.emoji !== undefined) tags.push(["emoji", input.emoji]);
  if (input.expiresAt !== undefined) {
    if (!Number.isInteger(input.expiresAt) || input.expiresAt <= 0) {
      throw new BuzzValidationError("expiresAt must be a positive unix timestamp", {
        field: "expiresAt",
      });
    }
    tags.push(["expiration", String(input.expiresAt)]);
  }
  return { kind: KIND.USER_STATUS, tags, content: input.text };
}

/** Build an ephemeral presence update (`kind:20001`). Truncates status at 128 chars. */
export function buildPresenceUpdate(status: string): UnsignedEvent {
  return {
    kind: KIND.PRESENCE_UPDATE,
    tags: [],
    content: status.slice(0, 128),
  };
}

/** Build an owner-authored agent presence heartbeat (`kind:20003`, max 256 agents). */
export function buildAgentPresence(
  agentPubkeys: readonly PubkeyInput[],
  status: "online" | "away" | "offline",
): UnsignedEvent {
  if (agentPubkeys.length === 0 || agentPubkeys.length > 256) {
    throw new BuzzValidationError("agentPresence requires 1..=256 agent pubkeys", {
      field: "agentPubkeys",
    });
  }
  const tags: Tag[] = agentPubkeys.map((pk) => ["p", normalizePubkey(pk, "agentPubkey")]);
  return {
    kind: KIND.AGENT_PRESENCE,
    tags,
    content: status,
  };
}

/** Build an ephemeral typing indicator (`kind:20002`). */
export function buildTypingIndicator(input: {
  readonly channelId: ChannelIdInput;
  readonly rootEventId?: EventIdInput;
}): UnsignedEvent {
  const tags: Tag[] = [["h", normalizeChannelId(input.channelId)]];
  if (input.rootEventId !== undefined) {
    tags.push(["e", normalizeEventId(input.rootEventId, "rootEventId"), "", "root"]);
  }
  return { kind: KIND.TYPING_INDICATOR, tags, content: "" };
}

/** Build a NIP-ER encrypted author-only reminder (`kind:30300`). */
export function buildEventReminder(input: {
  readonly id?: string;
  readonly notBefore?: number;
  readonly encryptedContent: string;
}): UnsignedEvent {
  const tags: Tag[] = [["d", input.id ?? randomUuid()]];
  if (input.notBefore !== undefined) {
    if (!Number.isInteger(input.notBefore) || input.notBefore <= 0) {
      throw new BuzzValidationError("notBefore must be a positive unix timestamp", {
        field: "notBefore",
      });
    }
    tags.push(["not_before", String(input.notBefore)]);
  }
  return {
    kind: KIND.EVENT_REMINDER,
    tags,
    content: input.encryptedContent,
  };
}

/** Build a NIP-RS encrypted cross-device read state blob (`kind:30078`). */
export function buildReadState(input: {
  readonly dTag?: string;
  readonly encryptedContent: string;
}): UnsignedEvent {
  return {
    kind: KIND.READ_STATE,
    tags: [["d", input.dTag ?? "buzz:read-state"]],
    content: input.encryptedContent,
  };
}
