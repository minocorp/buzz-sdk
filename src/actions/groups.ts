import {
  buildAddMembers,
  buildCreateGroup,
  buildRemoveMember,
  buildUpdateChannel,
} from "../protocol/builders/channel.js";
import { normalizeChannelId } from "../protocol/crypto.js";
import {
  decodeChannelMembers,
  decodeChannelMetadata,
  parseBatchMembersResult,
} from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import type {
  BatchMembersResult,
  Channel,
  ChannelId,
  ChannelIdInput,
  ChannelMember,
  MemberRole,
  PubkeyInput,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface GroupsActions {
  create(input: {
    readonly id?: ChannelIdInput;
    readonly name: string;
    readonly description?: string;
    readonly adminAdds?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly groupId: ChannelId; readonly receipt: PublishReceipt }>;
  list(options?: { readonly limit?: number; readonly signal?: AbortSignal }): Promise<Channel[]>;
  get(
    groupId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<{ readonly group: Channel; readonly members: readonly ChannelMember[] } | undefined>;
  update(
    groupId: ChannelIdInput,
    patch: { readonly name?: string; readonly description?: string; readonly adminAdds?: boolean },
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  addMembers(
    groupId: ChannelIdInput,
    members: readonly Readonly<{ pubkey: PubkeyInput; role?: MemberRole }>[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<BatchMembersResult>;
  removeMember(
    groupId: ChannelIdInput,
    pubkey: PubkeyInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
}

export function createGroupsActions(transport: BuzzTransport): GroupsActions {
  return {
    async create(
      input,
    ): Promise<{ readonly groupId: ChannelId; readonly receipt: PublishReceipt }> {
      const { groupId, event } = buildCreateGroup(input);
      const receipt = await transport.publishReceipt(
        event,
        input.signal ? { signal: input.signal } : undefined,
      );
      return { groupId, receipt };
    },

    async list(options): Promise<Channel[]> {
      const events = await transport.query(
        { kinds: [KIND.NIP29_GROUP_METADATA], "#t": ["group"], limit: options?.limit ?? 200 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const groups: Channel[] = [];
      for (const ev of events) {
        const ch = decodeChannelMetadata(ev);
        if (ch && ch.type === "group") groups.push(ch);
      }
      return groups;
    },

    async get(groupId, options) {
      const id = normalizeChannelId(groupId, "groupId");
      const [metaEvents, memberEvents] = await Promise.all([
        transport.query(
          { kinds: [KIND.NIP29_GROUP_METADATA], "#d": [id], limit: 1 },
          options?.signal ? { signal: options.signal } : undefined,
        ),
        transport.query(
          { kinds: [KIND.NIP29_GROUP_MEMBERS], "#d": [id], limit: 1 },
          options?.signal ? { signal: options.signal } : undefined,
        ),
      ]);
      const group = metaEvents[0] ? decodeChannelMetadata(metaEvents[0]) : undefined;
      if (!group) return undefined;
      const members = memberEvents[0] ? decodeChannelMembers(memberEvents[0]) : [];
      return { group, members };
    },

    update(groupId, patch, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildUpdateChannel(groupId, patch),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async addMembers(groupId, members, options): Promise<BatchMembersResult> {
      const receipt = await transport.publishReceipt(
        buildAddMembers(groupId, members),
        options?.signal ? { signal: options.signal } : undefined,
      );
      return parseBatchMembersResult(receipt);
    },

    removeMember(groupId, pubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildRemoveMember(groupId, pubkey),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },
  };
}

export function groupsActions(transport: BuzzTransport): { readonly groups: GroupsActions } {
  return { groups: createGroupsActions(transport) };
}
