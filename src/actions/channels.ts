import {
  buildAddMembers,
  buildCreateChannel,
  buildDeleteChannel,
  buildJoinChannel,
  buildLeaveChannel,
  buildRemoveMember,
  buildSoloMemberRole,
  buildUpdateChannel,
  type CreateChannelInput,
  type UpdateChannelInput,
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

export interface ChannelsActions {
  list(options?: {
    readonly includeArchived?: boolean;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<Channel[]>;
  get(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<Channel | undefined>;
  search(query: string, options?: { readonly signal?: AbortSignal }): Promise<Channel[]>;
  create(
    input: CreateChannelInput & { readonly signal?: AbortSignal },
  ): Promise<{ readonly channelId: ChannelId; readonly receipt: PublishReceipt }>;
  update(
    channelId: ChannelIdInput,
    patch: UpdateChannelInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  setTopic(
    channelId: ChannelIdInput,
    topic: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  setPurpose(
    channelId: ChannelIdInput,
    purpose: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  join(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  leave(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  archive(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  unarchive(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  delete(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  members(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<ChannelMember[]>;
  admins(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<ChannelMember[]>;
  addMembers(
    channelId: ChannelIdInput,
    members: readonly Readonly<{ pubkey: PubkeyInput; role?: MemberRole }>[],
    options?: { readonly defaultRole?: MemberRole; readonly signal?: AbortSignal },
  ): Promise<BatchMembersResult>;
  removeMember(
    channelId: ChannelIdInput,
    pubkey: PubkeyInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  setSoloRole(
    channelId: ChannelIdInput,
    pubkey: PubkeyInput,
    role: MemberRole,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  isMember(
    channelId: ChannelIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<boolean>;
}

export function createChannelsActions(transport: BuzzTransport): ChannelsActions {
  return {
    async list(options): Promise<Channel[]> {
      const events = await transport.query(
        { kinds: [KIND.NIP29_GROUP_METADATA], limit: options?.limit ?? 500 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const channels: Channel[] = [];
      for (const ev of events) {
        const ch = decodeChannelMetadata(ev);
        if (!ch) continue;
        if (ch.type === "dm" || ch.type === "group" || ch.type === "system") continue;
        if (!options?.includeArchived && ch.archived) continue;
        channels.push(ch);
      }
      return channels;
    },

    async get(channelId, options): Promise<Channel | undefined> {
      const id = normalizeChannelId(channelId);
      const events = await transport.query(
        { kinds: [KIND.NIP29_GROUP_METADATA], "#d": [id], limit: 1 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const first = events[0];
      return first ? decodeChannelMetadata(first) : undefined;
    },

    async search(query, options): Promise<Channel[]> {
      const q = query.trim().toLowerCase();
      const all = await this.list(options?.signal ? { signal: options.signal } : undefined);
      if (q.length === 0) return all;
      return all.filter(
        (c) =>
          c.name.toLowerCase().includes(q) || (c.description?.toLowerCase().includes(q) ?? false),
      );
    },

    async create(
      input,
    ): Promise<{ readonly channelId: ChannelId; readonly receipt: PublishReceipt }> {
      if (input.unlisted === true) {
        await transport.info.requireExtension(
          "buzz-unlisted-channels",
          input.signal ? { signal: input.signal } : undefined,
        );
      }
      if (input.adminAdds === true) {
        await transport.info.requireExtension(
          "buzz-admin-adds",
          input.signal ? { signal: input.signal } : undefined,
        );
      }
      const { channelId, event } = buildCreateChannel(input);
      const receipt = await transport.publishReceipt(
        event,
        input.signal ? { signal: input.signal } : undefined,
      );
      return { channelId, receipt };
    },

    async update(channelId, patch, options): Promise<PublishReceipt> {
      if (patch.unlisted === true) {
        await transport.info.requireExtension(
          "buzz-unlisted-channels",
          options?.signal ? { signal: options.signal } : undefined,
        );
      }
      if (patch.adminAdds === true) {
        await transport.info.requireExtension(
          "buzz-admin-adds",
          options?.signal ? { signal: options.signal } : undefined,
        );
      }
      const event = buildUpdateChannel(channelId, patch);
      return transport.publishReceipt(
        event,
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    setTopic(channelId, topic, options): Promise<PublishReceipt> {
      return this.update(channelId, { topic }, options);
    },

    setPurpose(channelId, purpose, options): Promise<PublishReceipt> {
      return this.update(channelId, { purpose }, options);
    },

    join(channelId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildJoinChannel(channelId),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    leave(channelId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildLeaveChannel(channelId),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    archive(channelId, options): Promise<PublishReceipt> {
      return this.update(channelId, { archived: true }, options);
    },

    unarchive(channelId, options): Promise<PublishReceipt> {
      return this.update(channelId, { archived: false }, options);
    },

    delete(channelId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildDeleteChannel(channelId),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async members(channelId, options): Promise<ChannelMember[]> {
      const id = normalizeChannelId(channelId);
      const events = await transport.query(
        { kinds: [KIND.NIP29_GROUP_MEMBERS], "#d": [id], limit: 1 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      return events[0] ? decodeChannelMembers(events[0]) : [];
    },

    async admins(channelId, options): Promise<ChannelMember[]> {
      const id = normalizeChannelId(channelId);
      const events = await transport.query(
        { kinds: [KIND.NIP29_GROUP_ADMINS], "#d": [id], limit: 1 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      return events[0] ? decodeChannelMembers(events[0]) : [];
    },

    async addMembers(channelId, members, options): Promise<BatchMembersResult> {
      const event = buildAddMembers(channelId, members, options?.defaultRole);
      const receipt = await transport.publishReceipt(
        event,
        options?.signal ? { signal: options.signal } : undefined,
      );
      return parseBatchMembersResult(receipt);
    },

    removeMember(channelId, pubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildRemoveMember(channelId, pubkey),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async setSoloRole(channelId, pubkey, role, options): Promise<PublishReceipt> {
      await transport.info.requireExtension(
        "buzz-solo-member-role",
        options?.signal ? { signal: options.signal } : undefined,
      );
      return transport.publishReceipt(
        buildSoloMemberRole(channelId, pubkey, role),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async isMember(channelId, options): Promise<boolean> {
      const me = await transport.getPublicKey();
      const id = normalizeChannelId(channelId);
      // Works even for write-only `writer` role via COUNT self-entry check (NOSTR.md)
      const res = await transport.count(
        { kinds: [KIND.NIP29_GROUP_MEMBERS], "#d": [id], "#p": [me], limit: 1 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      return res.count > 0;
    },
  };
}

export function channelsActions(transport: BuzzTransport): { readonly channels: ChannelsActions } {
  return { channels: createChannelsActions(transport) };
}
