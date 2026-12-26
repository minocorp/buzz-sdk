import {
  buildCancelScheduleInstruction,
  buildDeleteMessage,
  buildDiffMessage,
  buildEditMessage,
  buildMessage,
  buildPinMessage,
  buildReport,
  buildScheduleInstruction,
  buildVote,
  type ReportCategory,
} from "../protocol/builders/message.js";
import { normalizeChannelId, normalizeEventId } from "../protocol/crypto.js";
import { decodeChannelMembers, decodeMessage } from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import { parseBuzzLink } from "../protocol/links.js";
import {
  extractAtMentionsWithKnown,
  extractNostrUris,
  matchNamesToProfiles,
  mergeMentions,
  normalizeMentionPubkeys,
  stripCodeRegions,
} from "../protocol/mentions.js";
import { parseThreadMarkers, resolveThread } from "../protocol/nip10.js";
import {
  buildChannelWindowFilter,
  buildThreadWindowFilter,
  decodeChannelWindowResponse,
  decodeThreadWindowResponse,
} from "../protocol/nip-cw.js";
import type {
  BlobDescriptor,
  BuzzQueryFilter,
  BuzzSubscription,
  ChannelIdInput,
  ChannelWindowPage,
  CustomEmoji,
  DiffMeta,
  EventIdHex,
  EventIdInput,
  Message,
  NostrEvent,
  PubkeyHex,
  PubkeyInput,
  PublishReceipt,
  SearchFacet,
  Tag,
  ThreadRef,
  ThreadWindowPage,
  VoteDirection,
  WindowCursor,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface SendMessageOptions {
  readonly channelId: ChannelIdInput;
  readonly content: string;
  readonly kind?: number;
  readonly mentions?: readonly PubkeyInput[];
  /**
   * Opt-in automatic `@Name` resolution via channel roster + profile query.
   * Defaults to `false` for zero hidden reads (and safe `writer` role compatibility).
   */
  readonly resolveMentions?: boolean;
  readonly groupMentions?: readonly ChannelIdInput[];
  readonly replyTo?:
    | { readonly eventId: EventIdInput; readonly rootEventId: EventIdInput }
    | { readonly eventId: EventIdInput };
  readonly broadcast?: boolean;
  readonly attachments?: readonly (BlobDescriptor | Tag)[];
  readonly customEmojis?: readonly CustomEmoji[];
  readonly extraTags?: readonly Tag[];
  readonly signal?: AbortSignal;
}

export interface SearchMessagesOptions {
  readonly query?: string;
  readonly channelId?: ChannelIdInput;
  readonly kinds?: readonly number[];
  readonly authors?: readonly PubkeyInput[];
  readonly sort?: "relevance" | "newest";
  readonly from?: "people" | "agents";
  readonly has?: readonly SearchFacet[];
  readonly page?: number;
  readonly limit?: number;
  readonly signal?: AbortSignal;
}

export interface MessagesActions {
  send(options: SendMessageOptions): Promise<PublishReceipt>;
  sendDiff(options: {
    readonly channelId: ChannelIdInput;
    readonly diff: string;
    readonly meta: DiffMeta;
    readonly thread?: ThreadRef;
    readonly mentions?: readonly PubkeyInput[];
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  edit(options: {
    readonly channelId: ChannelIdInput;
    readonly messageId: EventIdInput;
    readonly content: string;
    readonly preserveAttachments?: boolean;
    readonly attachments?: readonly (BlobDescriptor | Tag)[];
    readonly customEmojis?: readonly CustomEmoji[];
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  delete(options: {
    readonly messageId: EventIdInput;
    readonly channelId?: ChannelIdInput;
    readonly adminDelete?: boolean;
    readonly reason?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  vote(options: {
    readonly channelId: ChannelIdInput;
    readonly postId: EventIdInput;
    readonly direction: VoteDirection;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  pin(options: {
    readonly channelId: ChannelIdInput;
    readonly messageId: EventIdInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  unpin(options: {
    readonly channelId: ChannelIdInput;
    readonly messageId: EventIdInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  report(options: {
    readonly targetPubkey: PubkeyInput;
    readonly targetEventId?: EventIdInput;
    readonly channelId?: ChannelIdInput;
    readonly category: ReportCategory;
    readonly reason?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  list(options: {
    readonly channelId: ChannelIdInput;
    readonly kinds?: readonly number[];
    readonly since?: number;
    readonly until?: number;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<Message[]>;
  window(options: {
    readonly channelId: ChannelIdInput;
    readonly kinds?: readonly number[];
    readonly limit?: number;
    readonly includeSummaries?: boolean;
    readonly includeAux?: boolean;
    readonly cursor?: WindowCursor;
    readonly signal?: AbortSignal;
  }): Promise<ChannelWindowPage>;
  paginateWindow(options: {
    readonly channelId: ChannelIdInput;
    readonly kinds?: readonly number[];
    readonly limit?: number;
    readonly includeSummaries?: boolean;
    readonly includeAux?: boolean;
    readonly signal?: AbortSignal;
  }): AsyncIterable<ChannelWindowPage>;
  thread(
    eventIdOrLink: EventIdInput,
    options?: {
      readonly channelId?: ChannelIdInput;
      readonly limit?: number;
      readonly signal?: AbortSignal;
    },
  ): Promise<Message[]>;
  threadWindow(options: {
    readonly channelId: ChannelIdInput;
    readonly rootEventId: EventIdInput;
    readonly kinds?: readonly number[];
    readonly limit?: number;
    readonly includeAux?: boolean;
    readonly cursor?: WindowCursor;
    readonly signal?: AbortSignal;
  }): Promise<ThreadWindowPage>;
  search(options: SearchMessagesOptions): Promise<Message[]>;
  subscribe(options: {
    readonly channelId: ChannelIdInput;
    readonly kinds?: readonly number[];
    readonly since?: number;
    readonly limit?: number;
  }): BuzzSubscription<Message>;
  schedule(
    options: SendMessageOptions & { readonly notBefore: number; readonly id?: string },
  ): Promise<PublishReceipt>;
  listScheduled(options?: {
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<NostrEvent[]>;
  cancelScheduled(id: string, options?: { readonly signal?: AbortSignal }): Promise<PublishReceipt>;
}

async function resolveChannelMentions(
  transport: BuzzTransport,
  channelId: ChannelIdInput,
  content: string,
  signal?: AbortSignal,
): Promise<PubkeyHex[]> {
  const cleaned = stripCodeRegions(content);
  const nostrUris = extractNostrUris(content);
  if (!cleaned.includes("@")) return nostrUris;

  const chId = normalizeChannelId(channelId);
  const rosterEvents = await transport.query(
    { kinds: [KIND.NIP29_GROUP_MEMBERS], "#d": [chId], limit: 1 },
    signal ? { signal } : undefined,
  );
  const roster = rosterEvents[0] ? decodeChannelMembers(rosterEvents[0]) : [];
  if (roster.length === 0) return nostrUris;

  const profileEvents = await transport.query(
    { kinds: [KIND.PROFILE], authors: roster.map((m) => m.pubkey), limit: roster.length },
    signal ? { signal } : undefined,
  );
  const knownNames: string[] = [];
  const profiles = profileEvents.map((ev) => {
    try {
      const parsed = JSON.parse(ev.content) as { display_name?: unknown; name?: unknown };
      if (typeof parsed.display_name === "string" && parsed.display_name.length > 0) {
        knownNames.push(parsed.display_name);
      } else if (typeof parsed.name === "string" && parsed.name.length > 0) {
        knownNames.push(parsed.name);
      }
    } catch {
      // ignore
    }
    return { pubkey: ev.pubkey, contentJson: ev.content };
  });

  const atNames = extractAtMentionsWithKnown(cleaned, knownNames);
  const matched = matchNamesToProfiles(atNames, profiles);
  return mergeMentions(nostrUris, matched);
}

async function resolveReplyThread(
  transport: BuzzTransport,
  replyTo: NonNullable<SendMessageOptions["replyTo"]>,
  signal?: AbortSignal,
): Promise<ThreadRef> {
  if ("rootEventId" in replyTo && replyTo.rootEventId !== undefined) {
    return {
      rootEventId: replyTo.rootEventId,
      parentEventId: replyTo.eventId,
    };
  }
  const parentId = normalizeEventId(replyTo.eventId, "replyTo.eventId");
  const parents = await transport.query(
    { ids: [parentId], limit: 1 },
    signal ? { signal } : undefined,
  );
  const parent = parents[0];
  if (parent === undefined) {
    return { rootEventId: parentId, parentEventId: parentId };
  }
  const existing = resolveThread(parseThreadMarkers(parent.tags));
  return {
    rootEventId: existing?.rootId ?? parentId,
    parentEventId: parentId,
  };
}

export function createMessagesActions(transport: BuzzTransport): MessagesActions {
  const prepareMessageTemplate = async (options: SendMessageOptions) => {
    const senderPubkey = await transport.getPublicKey();
    const explicit = normalizeMentionPubkeys(options.mentions ?? [], senderPubkey);
    const autoResolved = options.resolveMentions
      ? await resolveChannelMentions(transport, options.channelId, options.content, options.signal)
      : [];
    const mentions = mergeMentions(explicit, normalizeMentionPubkeys(autoResolved, senderPubkey));
    const thread =
      options.replyTo !== undefined
        ? await resolveReplyThread(transport, options.replyTo, options.signal)
        : undefined;

    return buildMessage({
      channelId: options.channelId,
      content: options.content,
      ...(options.kind !== undefined ? { kind: options.kind } : {}),
      ...(thread !== undefined ? { thread } : {}),
      mentions,
      ...(options.groupMentions !== undefined ? { groupMentions: options.groupMentions } : {}),
      ...(options.broadcast !== undefined ? { broadcast: options.broadcast } : {}),
      ...(options.attachments !== undefined ? { attachments: options.attachments } : {}),
      ...(options.customEmojis !== undefined ? { customEmojis: options.customEmojis } : {}),
      ...(options.extraTags !== undefined ? { extraTags: options.extraTags } : {}),
    });
  };

  return {
    async send(options): Promise<PublishReceipt> {
      const template = await prepareMessageTemplate(options);
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async sendDiff(options): Promise<PublishReceipt> {
      const template = buildDiffMessage({
        channelId: options.channelId,
        diff: options.diff,
        meta: options.meta,
        ...(options.thread !== undefined ? { thread: options.thread } : {}),
        ...(options.mentions !== undefined ? { mentions: options.mentions } : {}),
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async edit(options): Promise<PublishReceipt> {
      let attachments = options.attachments;
      if (attachments === undefined && options.preserveAttachments !== false) {
        const existing = await transport.query(
          { ids: [normalizeEventId(options.messageId, "messageId")], limit: 1 },
          options.signal ? { signal: options.signal } : undefined,
        );
        const orig = existing[0];
        if (orig !== undefined) {
          const imetaTags = orig.tags.filter((t) => t[0] === "imeta");
          if (imetaTags.length > 0) attachments = imetaTags;
        }
      }
      const template = buildEditMessage({
        channelId: options.channelId,
        targetEventId: options.messageId,
        content: options.content,
        ...(attachments !== undefined ? { attachments } : {}),
        ...(options.customEmojis !== undefined ? { customEmojis: options.customEmojis } : {}),
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async delete(options): Promise<PublishReceipt> {
      const template = buildDeleteMessage({
        targetEventId: options.messageId,
        ...(options.channelId !== undefined ? { channelId: options.channelId } : {}),
        ...(options.adminDelete !== undefined ? { adminDelete: options.adminDelete } : {}),
        ...(options.reason !== undefined ? { reason: options.reason } : {}),
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async vote(options): Promise<PublishReceipt> {
      const template = buildVote({
        channelId: options.channelId,
        postId: options.postId,
        direction: options.direction,
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async pin(options): Promise<PublishReceipt> {
      const template = buildPinMessage({
        channelId: options.channelId,
        messageId: options.messageId,
        unpin: false,
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async unpin(options): Promise<PublishReceipt> {
      const template = buildPinMessage({
        channelId: options.channelId,
        messageId: options.messageId,
        unpin: true,
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async report(options): Promise<PublishReceipt> {
      const template = buildReport({
        targetPubkey: options.targetPubkey,
        ...(options.targetEventId !== undefined ? { targetEventId: options.targetEventId } : {}),
        ...(options.channelId !== undefined ? { channelId: options.channelId } : {}),
        category: options.category,
        ...(options.reason !== undefined ? { reason: options.reason } : {}),
      });
      return transport.publishReceipt(
        template,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async list(options): Promise<Message[]> {
      const filter: BuzzQueryFilter = {
        kinds: options.kinds ?? [
          KIND.STREAM_MESSAGE,
          KIND.STREAM_MESSAGE_V2,
          KIND.STREAM_MESSAGE_DIFF,
          KIND.FORUM_POST,
          KIND.FORUM_COMMENT,
        ],
        "#h": [normalizeChannelId(options.channelId)],
        ...(options.since !== undefined ? { since: options.since } : {}),
        ...(options.until !== undefined ? { until: options.until } : {}),
        limit: options.limit ?? 50,
      };
      const events = await transport.query(
        filter,
        options.signal ? { signal: options.signal } : undefined,
      );
      return events
        .map(decodeMessage)
        .sort((a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id));
    },

    async window(options): Promise<ChannelWindowPage> {
      const filter = buildChannelWindowFilter({
        channelId: options.channelId,
        ...(options.kinds !== undefined ? { kinds: options.kinds } : {}),
        ...(options.limit !== undefined ? { limit: options.limit } : {}),
        ...(options.includeSummaries !== undefined
          ? { includeSummaries: options.includeSummaries }
          : {}),
        ...(options.includeAux !== undefined ? { includeAux: options.includeAux } : {}),
        ...(options.cursor !== undefined ? { cursor: options.cursor } : {}),
      });
      const events = await transport.query(
        filter,
        options.signal ? { signal: options.signal } : undefined,
      );
      return decodeChannelWindowResponse(events, decodeMessage);
    },

    async *paginateWindow(options): AsyncIterable<ChannelWindowPage> {
      let cursor: WindowCursor | undefined;
      while (true) {
        const page = await this.window({
          ...options,
          ...(cursor !== undefined ? { cursor } : {}),
        });
        yield page;
        if (!page.hasMore || page.nextCursor === null) break;
        cursor = page.nextCursor;
      }
    },

    async thread(eventIdOrLink, options): Promise<Message[]> {
      let eventId: EventIdHex;
      let channelId = options?.channelId;
      if (eventIdOrLink.trim().startsWith("buzz://")) {
        const parsed = parseBuzzLink(eventIdOrLink);
        if (parsed.type !== "message") {
          return [];
        }
        eventId = parsed.eventId;
        channelId = channelId ?? parsed.channelId;
      } else {
        eventId = normalizeEventId(eventIdOrLink);
      }

      const seedEvents = await transport.query(
        { ids: [eventId], limit: 1 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const seed = seedEvents[0];
      const rootId =
        seed !== undefined
          ? (resolveThread(parseThreadMarkers(seed.tags))?.rootId ?? seed.id)
          : eventId;

      const replyFilter: BuzzQueryFilter = {
        "#e": [rootId],
        ...(channelId !== undefined ? { "#h": [normalizeChannelId(channelId)] } : {}),
        limit: options?.limit ?? 200,
      };
      const [rootEvents, replies] = await Promise.all([
        rootId === eventId && seed !== undefined
          ? Promise.resolve([seed])
          : transport.query(
              { ids: [rootId], limit: 1 },
              options?.signal ? { signal: options.signal } : undefined,
            ),
        transport.query(replyFilter, options?.signal ? { signal: options.signal } : undefined),
      ]);

      const byId = new Map<string, Message>();
      for (const ev of [...rootEvents, ...replies]) {
        byId.set(ev.id, decodeMessage(ev));
      }
      return [...byId.values()].sort(
        (a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id),
      );
    },

    async threadWindow(options): Promise<ThreadWindowPage> {
      const filter = buildThreadWindowFilter({
        channelId: options.channelId,
        rootEventId: options.rootEventId,
        ...(options.kinds !== undefined ? { kinds: options.kinds } : {}),
        ...(options.limit !== undefined ? { limit: options.limit } : {}),
        ...(options.includeAux !== undefined ? { includeAux: options.includeAux } : {}),
        ...(options.cursor !== undefined ? { cursor: options.cursor } : {}),
      });
      const events = await transport.query(
        filter,
        options.signal ? { signal: options.signal } : undefined,
      );
      return decodeThreadWindowResponse(events, decodeMessage);
    },

    async search(options): Promise<Message[]> {
      if (options.sort === "newest") {
        await transport.info.requireExtension(
          "buzz-search-sort",
          options.signal ? { signal: options.signal } : undefined,
        );
      }
      if (options.from !== undefined) {
        await transport.info.requireExtension(
          "buzz-search-from",
          options.signal ? { signal: options.signal } : undefined,
        );
      }
      if (options.has !== undefined && options.has.length > 0) {
        await transport.info.requireExtension(
          "buzz-search-has",
          options.signal ? { signal: options.signal } : undefined,
        );
      }
      const filter: BuzzQueryFilter = {
        kinds: options.kinds ?? [
          KIND.STREAM_MESSAGE,
          KIND.STREAM_MESSAGE_V2,
          KIND.FORUM_POST,
          KIND.FORUM_COMMENT,
        ],
        ...(options.query !== undefined ? { search: options.query } : {}),
        ...(options.channelId !== undefined
          ? { "#h": [normalizeChannelId(options.channelId)] }
          : {}),
        ...(options.authors !== undefined && options.authors.length > 0
          ? { authors: normalizeMentionPubkeys(options.authors) }
          : {}),
        ...(options.sort !== undefined ? { search_sort: options.sort } : {}),
        ...(options.from !== undefined ? { search_from: options.from } : {}),
        ...(options.has !== undefined && options.has.length > 0 ? { search_has: options.has } : {}),
        ...(options.page !== undefined ? { page: options.page } : {}),
        limit: options.limit ?? 30,
      };
      const events = await transport.query(
        filter,
        options.signal ? { signal: options.signal } : undefined,
      );
      return events.map(decodeMessage);
    },

    subscribe(options): BuzzSubscription<Message> {
      return transport.subscribe(
        [
          {
            kinds: options.kinds ?? [
              KIND.STREAM_MESSAGE,
              KIND.STREAM_MESSAGE_V2,
              KIND.STREAM_MESSAGE_DIFF,
              KIND.FORUM_POST,
              KIND.FORUM_COMMENT,
            ],
            "#h": [normalizeChannelId(options.channelId)],
            ...(options.since !== undefined ? { since: options.since } : {}),
            ...(options.limit !== undefined ? { limit: options.limit } : {}),
          },
        ],
        (ev) => decodeMessage(ev),
      );
    },

    async schedule(options): Promise<PublishReceipt> {
      const innerTemplate = await prepareMessageTemplate(options);
      const signedMessage = await transport.signEvent(innerTemplate);
      const instruction = buildScheduleInstruction({
        ...(options.id !== undefined ? { id: options.id } : {}),
        notBefore: options.notBefore,
        signedMessage,
      });
      return transport.publishReceipt(
        instruction,
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async listScheduled(options): Promise<NostrEvent[]> {
      const me = await transport.getPublicKey();
      return transport.query(
        {
          kinds: [KIND.SCHEDULE_INSTRUCTION],
          authors: [me],
          limit: options?.limit ?? 50,
        },
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async cancelScheduled(id, options): Promise<PublishReceipt> {
      const template = buildCancelScheduleInstruction(id);
      return transport.publishReceipt(
        template,
        options?.signal ? { signal: options.signal } : undefined,
      );
    },
  };
}

export function messagesActions(transport: BuzzTransport): { readonly messages: MessagesActions } {
  return { messages: createMessagesActions(transport) };
}
