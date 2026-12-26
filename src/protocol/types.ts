declare const brand: unique symbol;

export type Brand<T, B extends string> = T & { readonly [brand]: B };

/** Canonical 64-char lowercase hex x-only secp256k1 public key. */
export type PubkeyHex = Brand<string, "PubkeyHex">;
/** Canonical 64-char lowercase hex Nostr event ID (SHA-256). */
export type EventIdHex = Brand<string, "EventIdHex">;
/** Canonical lowercase UUID v4/v7 channel or group identifier. */
export type ChannelId = Brand<string, "ChannelId">;
/** Canonical 64-char lowercase hex SHA-256 digest. */
export type Sha256Hex = Brand<string, "Sha256Hex">;

/** Public key input accepted at SDK boundaries: 64-char hex or `npub1...`. */
export type PubkeyInput = PubkeyHex | string;
/** Event ID input accepted at SDK boundaries: 64-char hex or `note1...` / `nevent1...`. */
export type EventIdInput = EventIdHex | string;
/** Channel ID input accepted at SDK boundaries: UUID string. */
export type ChannelIdInput = ChannelId | string;

export type Tag = readonly string[];

export interface UnsignedEvent {
  readonly kind: number;
  readonly created_at?: number;
  readonly tags: readonly Tag[];
  readonly content: string;
}

export interface NostrEvent {
  readonly id: EventIdHex;
  readonly pubkey: PubkeyHex;
  readonly created_at: number;
  readonly kind: number;
  readonly tags: readonly Tag[];
  readonly content: string;
  readonly sig: string;
}

/** Standard NIP-01 subscription/query filter. */
export interface NostrFilter {
  readonly ids?: readonly string[];
  readonly authors?: readonly string[];
  readonly kinds?: readonly number[];
  readonly since?: number;
  readonly until?: number;
  readonly limit?: number;
  readonly search?: string;
  readonly [tag: `#${string}`]: readonly string[] | undefined;
}

/** Extended Buzz HTTP `/query` filter (NIP-50 extensions, NIP-CW windows, NIP-AR artifacts). */
export interface BuzzQueryFilter extends NostrFilter {
  readonly page?: number;
  readonly search_sort?: "relevance" | "newest";
  readonly search_from?: "people" | "agents";
  readonly search_has?: readonly SearchFacet[];
  readonly top_level?: boolean;
  readonly include_summaries?: boolean;
  readonly include_aux?: boolean;
  readonly before_id?: string;
  readonly thread_root?: string;
  readonly artifact?: string;
  readonly [ext: string]: unknown;
}

export type SearchFacet = "link" | "image" | "video" | "file" | "media" | "code";

// ── NIP-11 Relay Info & Capabilities ─────────────────────────────────────────

export interface RelayLimitation {
  readonly max_message_length?: number;
  readonly max_subscriptions?: number;
  readonly max_filters?: number;
  readonly max_limit?: number;
  readonly max_subid_length?: number;
  readonly min_pow_difficulty?: number;
  readonly auth_required?: boolean;
  readonly payment_required?: boolean;
  readonly restricted_writes?: boolean;
  readonly federated_identity?: boolean;
  readonly due_delivery_mode?: string;
  readonly max_not_before_delta?: number;
}

export interface BuzzV1Descriptor {
  readonly version: number;
  readonly base_path: string;
  readonly retention_seconds: number;
  readonly max_rows: number;
  readonly max_intents: number;
  readonly eligible_kinds: readonly number[];
}

export interface GifDescriptor {
  readonly provider: string;
  readonly search: string;
  readonly share: string;
}

export interface LiveMentionsDescriptor {
  readonly version: number;
  readonly marker: Readonly<{ tag: string; value: string }>;
  readonly kinds: readonly number[];
  readonly max_p_values: number;
  readonly max_subscriptions_per_connection: number;
  readonly max_history_limit: number;
}

export interface ArtifactsDescriptor {
  readonly version: number;
  readonly revision_kind: number;
  readonly removal_kind: number;
  readonly query: string;
  readonly count: string;
  readonly modes: readonly string[];
  readonly sync?: Readonly<{ version: number; max_events: number }>;
  readonly websocket_query_extensions?: boolean;
  readonly max_tags?: number;
  readonly max_tag_name_bytes?: number;
  readonly max_tag_value_bytes?: number;
  readonly max_tag_bytes?: number;
  readonly max_predicates?: number;
  readonly max_values?: number;
  readonly max_page_size?: number;
  readonly max_offset?: number;
  readonly max_filters?: number;
  readonly query_timeout_ms?: number;
}

export interface RelayInfo {
  readonly name: string;
  readonly description: string;
  readonly icon?: string;
  readonly pubkey?: string;
  readonly contact?: string;
  readonly supported_nips: readonly number[];
  readonly supported_extensions?: readonly string[];
  readonly software: string;
  readonly version: string;
  readonly source_sha?: string;
  readonly limitation?: RelayLimitation;
  readonly self?: PubkeyHex;
  readonly requires_nip_fi?: boolean;
  readonly buzz_v1?: BuzzV1Descriptor;
  readonly gif?: GifDescriptor;
  readonly live_mentions?: LiveMentionsDescriptor;
  readonly artifacts?: ArtifactsDescriptor;
  readonly read_state_snapshot?: Record<string, unknown>;
  readonly membership_snapshot?: Record<string, unknown>;
  readonly membership_public?: Record<string, unknown>;
  readonly push?: Record<string, unknown>;
  readonly send_later?: Record<string, unknown>;
  readonly pairing_relay_url?: string;
  readonly admin_api?: string;
  readonly webhook_gateway_api?: string;
  readonly federated_identity?: Record<string, unknown>;
  readonly workflow_agent_mentions?: "any" | "owner" | (string & {});
}

// ── Semantic Delivery Outcomes ───────────────────────────────────────────────

export type RejectionPrefix =
  | "invalid"
  | "restricted"
  | "blocked"
  | "duplicate"
  | "conflict"
  | "rate-limited"
  | "auth-required"
  | "error"
  | "unknown";

export interface PublishReceipt {
  readonly status: "accepted" | "duplicate";
  readonly eventId: EventIdHex;
  readonly event: NostrEvent;
  readonly message: string;
}

export type PublishOutcome =
  | PublishReceipt
  | Readonly<{
      status: "rejected";
      eventId: EventIdHex;
      event: NostrEvent;
      prefix: RejectionPrefix;
      reason: string;
      message: string;
    }>;

// ── Shared Domain Value Objects ──────────────────────────────────────────────

export type ChannelVisibility = "open" | "private";
export type ChannelJoinRole = "member" | "guest";
export type ChannelType = "stream" | "forum" | "dm" | "group" | "system" | (string & {});
export type MemberRole = "owner" | "admin" | "member" | "bot" | "guest" | "writer" | (string & {});
export type VoteDirection = "up" | "down";
export type DirectMessageHistory = boolean | "ask" | "agents";

export interface ThreadRef {
  readonly rootEventId: EventIdInput;
  readonly parentEventId: EventIdInput;
}

export interface CustomEmoji {
  readonly shortcode: string;
  readonly url: string;
}

export interface BlobDescriptor {
  readonly url: string;
  readonly sha256: Sha256Hex;
  readonly size: number;
  readonly type: string;
  readonly uploaded: number;
  readonly dim?: string;
  readonly blurhash?: string;
  readonly thumb?: string;
  readonly duration?: number;
}

export interface MediaAttachment {
  readonly url: string;
  readonly mimeType?: string;
  readonly sha256?: Sha256Hex;
  readonly size?: number;
  readonly dim?: string;
  readonly blurhash?: string;
  readonly thumb?: string;
  readonly duration?: number;
  readonly alt?: string;
}

export interface DiffMeta {
  readonly repoUrl: string;
  readonly commitSha: string;
  readonly filePath?: string;
  readonly parentCommit?: string;
  readonly branch?: readonly [source: string, target: string];
  readonly prNumber?: number;
  readonly language?: string;
  readonly description?: string;
  readonly truncated?: boolean;
  readonly altText?: string;
}

// ── Decoded Domain Entities ──────────────────────────────────────────────────

export interface Message {
  readonly id: EventIdHex;
  readonly channelId?: ChannelId;
  readonly authorPubkey: PubkeyHex;
  readonly kind: number;
  readonly content: string;
  readonly createdAt: number;
  readonly subsecMs?: number;
  readonly broadcast: boolean;
  readonly thread?: Readonly<{ rootId: EventIdHex; parentId: EventIdHex }>;
  readonly mentions: readonly PubkeyHex[];
  readonly groupMentions: readonly ChannelId[];
  readonly attachments: readonly MediaAttachment[];
  readonly customEmojis: readonly CustomEmoji[];
  readonly raw: NostrEvent;
}

export interface Channel {
  readonly id: ChannelId;
  readonly name: string;
  readonly description?: string;
  readonly topic?: string;
  readonly purpose?: string;
  readonly type: ChannelType;
  readonly visibility: ChannelVisibility;
  readonly joinRole: ChannelJoinRole;
  readonly unlisted: boolean;
  readonly adminAdds: boolean;
  readonly hidden: boolean;
  readonly autoJoin: boolean;
  readonly archived: boolean;
  readonly ttlSeconds?: number;
  readonly creator?: PubkeyHex;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly labels: readonly string[];
  readonly raw: NostrEvent;
}

export interface ChannelMember {
  readonly pubkey: PubkeyHex;
  readonly role: MemberRole;
}

export interface BatchMembersResult {
  readonly added: readonly PubkeyHex[];
  readonly updated: readonly PubkeyHex[];
  readonly alreadyMember: readonly PubkeyHex[];
  readonly rejected: readonly Readonly<{ reason: string; pubkeys: readonly PubkeyHex[] }>[];
  readonly receipt: PublishReceipt;
}

export interface UserProfile {
  readonly pubkey: PubkeyHex;
  readonly name?: string;
  readonly displayName?: string;
  readonly about?: string;
  readonly picture?: string;
  readonly nip05?: string;
  readonly verifiedName?: string;
  readonly verifiedAt?: number;
  readonly updatedAt: number;
  readonly raw: NostrEvent;
  readonly verifiedRaw?: NostrEvent;
}

export interface ReactionSummary {
  readonly emoji: string;
  readonly count: number;
  readonly pubkeys: readonly PubkeyHex[];
  readonly customEmoji?: CustomEmoji;
}

export interface CanvasDocument {
  readonly channelId: ChannelId;
  readonly eventId: EventIdHex;
  readonly content: string;
  readonly authorPubkey: PubkeyHex;
  readonly updatedAt: number;
  readonly prevEventId?: EventIdHex;
  readonly raw: NostrEvent;
}

export interface ThreadSummary {
  readonly rootEventId: EventIdHex;
  readonly channelId: ChannelId;
  readonly replyCount: number;
  readonly descendantCount: number;
  readonly lastReplyAt: number | null;
  readonly participants: readonly PubkeyHex[];
  readonly raw: NostrEvent;
}

export interface WindowCursor {
  readonly createdAt: number;
  readonly id: EventIdHex;
}

export interface ChannelWindowPage {
  readonly messages: readonly Message[];
  readonly aux: readonly NostrEvent[];
  readonly threadSummaries: ReadonlyMap<EventIdHex, ThreadSummary>;
  readonly hasMore: boolean;
  readonly nextCursor: WindowCursor | null;
  readonly served: boolean;
  readonly boundsRaw?: NostrEvent;
}

export interface ThreadWindowPage {
  readonly replies: readonly Message[];
  readonly aux: readonly NostrEvent[];
  readonly hasMore: boolean;
  readonly nextCursor: WindowCursor | null;
  readonly served: boolean;
  readonly boundsRaw?: NostrEvent;
}

export interface EngramEntry {
  readonly slug: string;
  readonly value: string;
  readonly sha256: Sha256Hex;
  readonly createdAt: number;
  readonly eventId: EventIdHex;
  readonly raw: NostrEvent;
}

export interface BuzzSubscription<T> extends AsyncIterable<T>, AsyncDisposable {
  readonly id: string;
  readonly active: boolean;
  readonly ready: Promise<void>;
  on(event: "item", listener: (item: T) => void): () => void;
  on(event: "eose", listener: () => void): () => void;
  on(event: "closed", listener: (reason: string) => void): () => void;
  on(event: "error", listener: (error: Error) => void): () => void;
  close(): Promise<void>;
}
