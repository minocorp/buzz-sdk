import { BuzzValidationError } from "../../errors.js";
import { normalizeChannelId, normalizePubkey, randomUuid } from "../crypto.js";
import { KIND } from "../kinds.js";
import type {
  ChannelId,
  ChannelIdInput,
  ChannelJoinRole,
  ChannelType,
  ChannelVisibility,
  MemberRole,
  PubkeyInput,
  Tag,
  UnsignedEvent,
} from "../types.js";

export const MAX_BATCH_MEMBERS = 100;

/** Strip client-rendered leading `#` prefixes from channel names. */
export function canonicalChannelName(name: string): string {
  return name.trim().replace(/^#+/, "").trim();
}

/** Validate a people-only group handle (`[a-z0-9][a-z0-9_-]{0,63}`). Returns error message or `undefined`. */
export function groupHandleError(handle: string): string | undefined {
  const trimmed = handle.trim();
  if (trimmed.length === 0) return "group handle must not be empty";
  if (trimmed.length > 64) return "group handle exceeds 64 characters";
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(trimmed)) {
    return "group handle must start with [a-z0-9] and contain only [a-z0-9_-]";
  }
  return undefined;
}

export interface CreateChannelInput {
  readonly id?: ChannelIdInput;
  readonly name: string;
  readonly description?: string;
  readonly type?: ChannelType;
  readonly visibility?: ChannelVisibility;
  readonly joinRole?: ChannelJoinRole;
  readonly unlisted?: boolean;
  readonly adminAdds?: boolean;
  readonly ttlSeconds?: number;
  readonly labels?: readonly string[];
  readonly members?: readonly Readonly<{ pubkey: PubkeyInput; role?: MemberRole }>[];
}

/** Build a NIP-29 channel creation event (`kind:9007`). Returns `{ channelId, event }`. */
export function buildCreateChannel(input: CreateChannelInput): {
  readonly channelId: ChannelId;
  readonly event: UnsignedEvent;
} {
  const channelId = input.id !== undefined ? normalizeChannelId(input.id, "id") : randomUuid();
  const name = canonicalChannelName(input.name);
  if (name.length === 0) {
    throw new BuzzValidationError("channel name must not be empty", { field: "name" });
  }
  const tags: Tag[] = [
    ["h", channelId],
    ["name", name],
  ];
  if (input.description !== undefined) tags.push(["about", input.description]);
  if (input.type !== undefined) tags.push(["channel_type", input.type]);
  if (input.visibility !== undefined) tags.push(["visibility", input.visibility]);
  if (input.joinRole !== undefined) tags.push(["join_role", input.joinRole]);
  if (input.unlisted !== undefined) tags.push(["unlisted", input.unlisted ? "true" : "false"]);
  if (input.adminAdds !== undefined) tags.push(["admin_adds", input.adminAdds ? "true" : "false"]);
  if (input.ttlSeconds !== undefined) {
    if (!Number.isInteger(input.ttlSeconds) || input.ttlSeconds <= 0) {
      throw new BuzzValidationError("ttlSeconds must be a positive integer", {
        field: "ttlSeconds",
      });
    }
    tags.push(["ttl", String(input.ttlSeconds)]);
  }
  if (input.labels !== undefined) {
    for (const label of input.labels) {
      if (label.trim().length > 0) tags.push(["t", label.trim()]);
    }
  }
  if (input.members !== undefined) {
    if (input.members.length > MAX_BATCH_MEMBERS) {
      throw new BuzzValidationError(`at most ${MAX_BATCH_MEMBERS} initial members allowed`, {
        field: "members",
      });
    }
    for (const m of input.members) {
      const pk = normalizePubkey(m.pubkey, "member.pubkey");
      tags.push(m.role !== undefined ? ["p", pk, m.role] : ["p", pk]);
    }
  }
  return {
    channelId,
    event: { kind: KIND.NIP29_CREATE_GROUP, tags, content: "" },
  };
}

/** Build a people-only Buzz group creation event (`kind:9007`, `channel_type = "group"`). */
export function buildCreateGroup(input: {
  readonly id?: ChannelIdInput;
  readonly name: string;
  readonly description?: string;
  readonly adminAdds?: boolean;
}): { readonly groupId: ChannelId; readonly event: UnsignedEvent } {
  const err = groupHandleError(input.name);
  if (err !== undefined) {
    throw new BuzzValidationError(err, { field: "name" });
  }
  const { channelId, event } = buildCreateChannel({
    ...(input.id !== undefined ? { id: input.id } : {}),
    name: input.name.trim(),
    ...(input.description !== undefined ? { description: input.description } : {}),
    type: "group",
    visibility: "open",
    adminAdds: input.adminAdds ?? true,
  });
  return { groupId: channelId, event };
}

export interface UpdateChannelInput {
  readonly name?: string;
  readonly description?: string;
  readonly topic?: string;
  readonly purpose?: string;
  readonly visibility?: ChannelVisibility;
  readonly joinRole?: ChannelJoinRole;
  readonly unlisted?: boolean;
  readonly adminAdds?: boolean;
  readonly autoJoin?: boolean;
  readonly archived?: boolean;
  readonly ttlSeconds?: number | null;
  readonly labels?: readonly string[];
}

/** Build a NIP-29 partial metadata update event (`kind:9002`). Absent fields are untouched. */
export function buildUpdateChannel(
  channelId: ChannelIdInput,
  patch: UpdateChannelInput,
): UnsignedEvent {
  const tags: Tag[] = [["h", normalizeChannelId(channelId)]];
  if (patch.name !== undefined) {
    const name = canonicalChannelName(patch.name);
    if (name.length === 0) throw new BuzzValidationError("channel name must not be empty");
    tags.push(["name", name]);
  }
  if (patch.description !== undefined) tags.push(["about", patch.description]);
  if (patch.topic !== undefined) tags.push(["topic", patch.topic]);
  if (patch.purpose !== undefined) tags.push(["purpose", patch.purpose]);
  if (patch.visibility !== undefined) tags.push(["visibility", patch.visibility]);
  if (patch.joinRole !== undefined) tags.push(["join_role", patch.joinRole]);
  if (patch.unlisted !== undefined) tags.push(["unlisted", patch.unlisted ? "true" : "false"]);
  if (patch.adminAdds !== undefined) tags.push(["admin_adds", patch.adminAdds ? "true" : "false"]);
  if (patch.autoJoin !== undefined) tags.push(["auto_join", patch.autoJoin ? "true" : "false"]);
  if (patch.archived !== undefined) tags.push(["archived", patch.archived ? "true" : "false"]);
  if (patch.ttlSeconds !== undefined) {
    tags.push(["ttl", patch.ttlSeconds === null ? "0" : String(patch.ttlSeconds)]);
  }
  if (patch.labels !== undefined) {
    for (const label of patch.labels) tags.push(["t", label]);
  }
  if (tags.length === 1) {
    throw new BuzzValidationError("updateChannel requires at least one field to update");
  }
  return { kind: KIND.NIP29_EDIT_METADATA, tags, content: "" };
}

/** Build a NIP-29 add-members event (`kind:9000`, up to 100 members). */
export function buildAddMembers(
  channelId: ChannelIdInput,
  members: readonly Readonly<{ pubkey: PubkeyInput; role?: MemberRole }>[],
  defaultRole?: MemberRole,
): UnsignedEvent {
  if (members.length === 0) {
    throw new BuzzValidationError("at least one member is required", { field: "members" });
  }
  if (members.length > MAX_BATCH_MEMBERS) {
    throw new BuzzValidationError(`at most ${MAX_BATCH_MEMBERS} members per event`, {
      field: "members",
    });
  }
  const tags: Tag[] = [["h", normalizeChannelId(channelId)]];
  for (const m of members) {
    const pk = normalizePubkey(m.pubkey, "member.pubkey");
    tags.push(m.role !== undefined ? ["p", pk, m.role] : ["p", pk]);
  }
  if (defaultRole !== undefined) {
    tags.push(["role", defaultRole]);
  }
  return { kind: KIND.NIP29_PUT_USER, tags, content: "" };
}

/** Build a NIP-29 remove-member event (`kind:9001`). */
export function buildRemoveMember(channelId: ChannelIdInput, pubkey: PubkeyInput): UnsignedEvent {
  return {
    kind: KIND.NIP29_REMOVE_USER,
    tags: [
      ["h", normalizeChannelId(channelId)],
      ["p", normalizePubkey(pubkey, "pubkey")],
    ],
    content: "",
  };
}

/** Build a NIP-29 self-join event (`kind:9021`). */
export function buildJoinChannel(channelId: ChannelIdInput): UnsignedEvent {
  return {
    kind: KIND.NIP29_JOIN_REQUEST,
    tags: [["h", normalizeChannelId(channelId)]],
    content: "",
  };
}

/** Build a NIP-29 leave event (`kind:9022`). */
export function buildLeaveChannel(channelId: ChannelIdInput): UnsignedEvent {
  return {
    kind: KIND.NIP29_LEAVE_REQUEST,
    tags: [["h", normalizeChannelId(channelId)]],
    content: "",
  };
}

/** Build a NIP-29 channel deletion event (`kind:9008`, owner only). */
export function buildDeleteChannel(channelId: ChannelIdInput): UnsignedEvent {
  return {
    kind: KIND.NIP29_DELETE_GROUP,
    tags: [["h", normalizeChannelId(channelId)]],
    content: "",
  };
}

/** Build a Solo channel member role change event (`kind:9050`). */
export function buildSoloMemberRole(
  channelId: ChannelIdInput,
  pubkey: PubkeyInput,
  role: MemberRole,
): UnsignedEvent {
  return {
    kind: KIND.SOLO_MEMBER_ROLE,
    tags: [
      ["h", normalizeChannelId(channelId)],
      ["p", normalizePubkey(pubkey, "pubkey")],
      ["role", role],
    ],
    content: "",
  };
}
