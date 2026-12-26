import type { NostrEvent } from "./types.js";

/**
 * Authoritative Buzz event kind registry, mirroring `crates/buzz-core/src/kind.rs`.
 */
export const KIND = {
  // Standard NIP kinds
  PROFILE: 0,
  TEXT_NOTE: 1,
  CONTACT_LIST: 3,
  DELETION: 5,
  REACTION: 7,
  STREAM_MESSAGE: 9,
  CHANNEL_METADATA: 41,
  GIFT_WRAP: 1059,
  FILE_METADATA: 1063,
  REPORT: 1984,

  // NIP-34 Git kinds
  GIT_PATCH: 1617,
  GIT_PULL_REQUEST: 1618,
  GIT_PR_UPDATE: 1619,
  GIT_ISSUE: 1621,
  GIT_STATUS_OPEN: 1630,
  GIT_STATUS_MERGED: 1631,
  GIT_STATUS_CLOSED: 1632,
  GIT_STATUS_DRAFT: 1633,

  // NIP-43 Relay membership & NIP-IA Identity archival notices
  NIP43_MEMBER_ADDED: 8000,
  NIP43_MEMBER_REMOVED: 8001,
  IA_ARCHIVED: 8002,
  IA_UNARCHIVED: 8003,

  // NIP-29 Group commands
  NIP29_PUT_USER: 9000,
  NIP29_REMOVE_USER: 9001,
  NIP29_EDIT_METADATA: 9002,
  NIP29_DELETE_EVENT: 9005,
  NIP29_CREATE_GROUP: 9007,
  NIP29_DELETE_GROUP: 9008,
  NIP29_CREATE_INVITE: 9009,
  NIP29_JOIN_REQUEST: 9021,
  NIP29_LEAVE_REQUEST: 9022,

  // Relay admin, NIP-IA, NIP-FI allowlist, Moderation, Solo, Git Governance commands
  RELAY_ADMIN_MIN: 9030,
  RELAY_ADMIN_MAX: 9034,
  IA_ARCHIVE_REQUEST: 9035,
  IA_UNARCHIVE_REQUEST: 9036,
  NIP_FI_ALLOWLIST_ADD: 9037,
  NIP_FI_ALLOWLIST_REMOVE: 9038,
  MODERATION_BAN: 9040,
  MODERATION_UNBAN: 9041,
  MODERATION_TIMEOUT: 9042,
  MODERATION_UNTIMEOUT: 9043,
  MODERATION_RESOLVE_REPORT: 9044,
  SOLO_MEMBER_ROLE: 9050,
  GOVERNANCE_COMMAND: 9060,
  GIT_EVIDENCE: 9061,
  GIT_GRANT: 9062,

  // Replaceable kinds (10000–19999)
  MUTE_LIST: 10000,
  PIN_LIST: 10001,
  NIP65_RELAY_LIST_METADATA: 10002,
  BOOKMARK_LIST: 10003,
  EMOJI_LIST: 10030,
  AGENT_PROFILE: 10100,
  NIP43_MEMBERSHIP_LIST: 13534,
  IA_ARCHIVED_LIST: 13535,

  // Ephemeral kinds (20000–29999)
  PRESENCE_UPDATE: 20001,
  TYPING_INDICATOR: 20002,
  AGENT_PRESENCE: 20003,
  AUTH: 22242,
  PAIRING: 24134,
  AGENT_OBSERVER_FRAME: 24200,
  BLOSSOM_AUTH: 24242,
  NOSTR_IDENTITY_BINDING: 24243,
  OPERATOR_LISTENER_REGISTRATION: 24245,
  READ_STATE_CHANGED: 24260,
  HUDDLE_REACTION: 24810,
  HTTP_AUTH: 27235,
  NIP_FI_ASSERTION: 27236,
  NIP43_LEAVE_REQUEST: 28936,

  // Parameterized replaceable kinds (30000–39999)
  FOLLOW_SET: 30000,
  BOOKMARK_SET: 30003,
  LONG_FORM: 30023,
  EMOJI_SET: 30030,
  READ_STATE: 30078,
  AGENT_ENGRAM: 30174,
  PERSONA: 30175,
  TEAM: 30176,
  MANAGED_AGENT: 30177,
  TEAM_CATALOG: 30178,
  PRIVATE_MANAGED_AGENT: 30179,
  EMOJI_ENTRY: 30180,
  AGENT_ROLE_GRANT: 30181,
  EVENT_REMINDER: 30300,
  USER_STATUS: 30315,
  PUSH_LEASE: 30350,
  SCHEDULE_INSTRUCTION: 30360,
  SCHEDULE_STATUS: 30361,
  VERIFIED_PROFILE: 30382,
  GIT_REPO_ANNOUNCEMENT: 30617,
  GIT_REPO_STATE: 30618,
  WORKFLOW_DEF: 30620,
  PROJECT: 30621,
  DM_VISIBILITY: 30622,
  CHANNEL_PINS: 30623,

  // Relay-signed NIP-29 & Buzz overlays (39000–39999)
  NIP29_GROUP_METADATA: 39000,
  NIP29_GROUP_ADMINS: 39001,
  NIP29_GROUP_MEMBERS: 39002,
  NIP29_GROUP_ROLES: 39003,
  THREAD_SUMMARY: 39005,
  WINDOW_BOUNDS: 39006,
  THREAD_WINDOW_BOUNDS: 39007,
  MEMBERSHIP_SNAPSHOT: 39008,
  MEMBERSHIP_PUBLIC: 39009,
  GOVERNANCE_STATE: 39010,

  // Buzz custom kinds (40000–49999)
  STREAM_MESSAGE_V2: 40002,
  STREAM_MESSAGE_EDIT: 40003,
  STREAM_MESSAGE_PINNED: 40004,
  STREAM_MESSAGE_BOOKMARKED: 40005,
  STREAM_MESSAGE_SCHEDULED: 40006,
  STREAM_REMINDER: 40007,
  STREAM_MESSAGE_DIFF: 40008,
  PIN_MESSAGE: 40010,
  UNPIN_MESSAGE: 40011,
  SYSTEM_MESSAGE: 40099,
  CANVAS: 40100,
  CHANNEL_SUMMARY: 40901,
  PRESENCE_SNAPSHOT: 40902,
  DM_CREATED: 41001,
  DM_OPEN: 41010,
  DM_ADD_MEMBER: 41011,
  DM_HIDE: 41012,
  PRODUCT_FEEDBACK: 42000,
  JOB_REQUEST: 43001,
  JOB_ACCEPTED: 43002,
  JOB_PROGRESS: 43003,
  JOB_RESULT: 43004,
  JOB_CANCEL: 43005,
  JOB_ERROR: 43006,
  MEMBER_ADDED_NOTIFICATION: 44100,
  MEMBER_REMOVED_NOTIFICATION: 44101,
  AGENT_TURN_METRIC: 44200,
  FORUM_POST: 45001,
  FORUM_VOTE: 45002,
  FORUM_COMMENT: 45003,
  ARTIFACT: 45010,
  ARTIFACT_REMOVAL: 45011,
  WORKFLOW_TRIGGERED: 46001,
  WORKFLOW_STEP_STARTED: 46002,
  WORKFLOW_STEP_COMPLETED: 46003,
  WORKFLOW_STEP_FAILED: 46004,
  WORKFLOW_COMPLETED: 46005,
  WORKFLOW_FAILED: 46006,
  WORKFLOW_CANCELLED: 46007,
  WORKFLOW_APPROVAL_REQUESTED: 46010,
  WORKFLOW_APPROVAL_GRANTED: 46011,
  WORKFLOW_APPROVAL_DENIED: 46012,
  WORKFLOW_TRIGGER: 46020,
  APPROVAL_GRANT: 46030,
  APPROVAL_DENY: 46031,
  AUDIT_ENTRY: 48001,
  HUDDLE_STARTED: 48100,
  HUDDLE_PARTICIPANT_JOINED: 48101,
  HUDDLE_PARTICIPANT_LEFT: 48102,
  HUDDLE_ENDED: 48103,
  HUDDLE_LIVENESS: 48104,
  HUDDLE_GUIDELINES: 48106,
  MEDIA_UPLOAD: 49001,
} as const;

export type BuzzKind = (typeof KIND)[keyof typeof KIND];

/** Kinds readable exclusively by their authenticated author. */
export const AUTHOR_ONLY_KINDS: ReadonlySet<number> = new Set([
  KIND.EVENT_REMINDER,
  KIND.PUSH_LEASE,
  KIND.PRIVATE_MANAGED_AGENT,
  KIND.SCHEDULE_INSTRUCTION,
]);

/** Kinds requiring `#p`-bound read authorization. */
export const P_GATED_KINDS: ReadonlySet<number> = new Set([
  KIND.AGENT_OBSERVER_FRAME,
  KIND.MEMBER_ADDED_NOTIFICATION,
  KIND.MEMBER_REMOVED_NOTIFICATION,
  KIND.GIFT_WRAP,
  KIND.DM_VISIBILITY,
  KIND.AGENT_TURN_METRIC,
  KIND.SCHEDULE_STATUS,
  KIND.READ_STATE_CHANGED,
]);

/** Kinds requiring result-level `#p` authorization even for `ids` lookups. */
export const RESULT_GATED_KINDS: ReadonlySet<number> = new Set([
  KIND.DM_VISIBILITY,
  KIND.AGENT_TURN_METRIC,
  KIND.MEMBER_ADDED_NOTIFICATION,
  KIND.MEMBER_REMOVED_NOTIFICATION,
  KIND.SCHEDULE_STATUS,
  KIND.READ_STATE_CHANGED,
]);

/** Kinds readable by foreign users only when carrying `["shared", "true"]`. */
export const SHARED_GATED_KINDS: ReadonlySet<number> = new Set([KIND.PERSONA, KIND.TEAM_CATALOG]);

/** Relay-signed kinds that must match NIP-11 `self` when signature verification is enabled. */
export const RELAY_SIGNED_KINDS: ReadonlySet<number> = new Set([
  KIND.NIP29_GROUP_METADATA,
  KIND.NIP29_GROUP_ADMINS,
  KIND.NIP29_GROUP_MEMBERS,
  KIND.NIP29_GROUP_ROLES,
  KIND.THREAD_SUMMARY,
  KIND.WINDOW_BOUNDS,
  KIND.THREAD_WINDOW_BOUNDS,
  KIND.MEMBERSHIP_SNAPSHOT,
  KIND.MEMBERSHIP_PUBLIC,
  KIND.GOVERNANCE_STATE,
  KIND.MEMBER_ADDED_NOTIFICATION,
  KIND.MEMBER_REMOVED_NOTIFICATION,
  KIND.NIP43_MEMBERSHIP_LIST,
  KIND.NIP43_MEMBER_ADDED,
  KIND.NIP43_MEMBER_REMOVED,
  KIND.IA_ARCHIVED,
  KIND.IA_UNARCHIVED,
  KIND.IA_ARCHIVED_LIST,
  KIND.VERIFIED_PROFILE,
  KIND.SCHEDULE_STATUS,
  KIND.READ_STATE_CHANGED,
]);

/** Ephemeral kinds (20000–29999): never persisted by the relay. */
export function isEphemeralKind(kind: number): boolean {
  return kind >= 20_000 && kind < 30_000;
}

/** Replaceable kinds (0, 3, 10000–19999). */
export function isReplaceableKind(kind: number): boolean {
  return kind === 0 || kind === 3 || (kind >= 10_000 && kind < 20_000);
}

/** Parameterized replaceable (addressable) kinds (30000–39999). */
export function isAddressableKind(kind: number): boolean {
  return kind >= 30_000 && kind < 40_000;
}

/** Moderation command kinds (9040–9044). */
export function isModerationKind(kind: number): boolean {
  return kind >= KIND.MODERATION_BAN && kind <= KIND.MODERATION_RESOLVE_REPORT;
}

/** Relay admin command kinds (9030–9034). */
export function isRelayAdminKind(kind: number): boolean {
  return kind >= KIND.RELAY_ADMIN_MIN && kind <= KIND.RELAY_ADMIN_MAX;
}

/** Identity archive / unarchive request kinds (9035–9036). */
export function isIdentityArchiveRequestKind(kind: number): boolean {
  return kind === KIND.IA_ARCHIVE_REQUEST || kind === KIND.IA_UNARCHIVE_REQUEST;
}

/**
 * Returns `true` for command kinds the relay executes on receipt outside event-ID
 * deduplication. Blind retries on ambiguous transport outcomes can repeat mutations.
 */
export function executesWithoutDedup(kind: number): boolean {
  return (
    isModerationKind(kind) ||
    isRelayAdminKind(kind) ||
    isIdentityArchiveRequestKind(kind) ||
    kind === KIND.NIP43_LEAVE_REQUEST
  );
}

/** Returns `true` if `event` is author-only (including a deletion targeting an author-only kind). */
export function isAuthorOnlyEvent(event: Pick<NostrEvent, "kind" | "tags">): boolean {
  if (AUTHOR_ONLY_KINDS.has(event.kind)) return true;
  if (event.kind !== KIND.DELETION) return false;
  for (const tag of event.tags) {
    if (tag[0] === "k" && tag[1] !== undefined) {
      const parsed = Number.parseInt(tag[1], 10);
      if (String(parsed) === tag[1] && AUTHOR_ONLY_KINDS.has(parsed)) {
        return true;
      }
    }
  }
  return false;
}

/** Returns `true` if `event` carries exact `["shared", "true"]` (and no malformed `shared` tags). */
export function isSharedEvent(event: Pick<NostrEvent, "tags">): boolean {
  let count = 0;
  for (const tag of event.tags) {
    if (tag[0] === "shared") {
      if (tag.length !== 2 || tag[1] !== "true") return false;
      count += 1;
    }
  }
  return count === 1;
}
