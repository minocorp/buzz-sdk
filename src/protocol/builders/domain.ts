import { BuzzValidationError } from "../../errors.js";
import {
  contentLooksLikeNip44,
  normalizeChannelId,
  normalizeEventId,
  normalizePubkey,
  normalizeSha256,
  randomUuid,
} from "../crypto.js";
import { KIND } from "../kinds.js";
import type {
  ChannelIdInput,
  EventIdInput,
  PubkeyInput,
  Sha256Hex,
  Tag,
  UnsignedEvent,
} from "../types.js";

// ── Agents (NIP-IA / NIP-OA / NIP-AP / NIP-AO / NIP-AM / Jobs) ──────────────

export function buildArchiveIdentityRequest(
  targetPubkey: PubkeyInput,
  reason?: string,
): UnsignedEvent {
  return {
    kind: KIND.IA_ARCHIVE_REQUEST,
    tags: [["p", normalizePubkey(targetPubkey, "targetPubkey")]],
    content: reason ?? "",
  };
}

export function buildUnarchiveIdentityRequest(
  targetPubkey: PubkeyInput,
  reason?: string,
): UnsignedEvent {
  return {
    kind: KIND.IA_UNARCHIVE_REQUEST,
    tags: [["p", normalizePubkey(targetPubkey, "targetPubkey")]],
    content: reason ?? "",
  };
}

export function buildAgentRoleGrant(input: {
  readonly agentPubkey: PubkeyInput;
  readonly role: string;
  readonly groupId: ChannelIdInput;
  readonly revoke?: boolean;
}): UnsignedEvent {
  const agent = normalizePubkey(input.agentPubkey, "agentPubkey");
  const group = normalizeChannelId(input.groupId, "groupId");
  const role = input.role.trim();
  if (role.length === 0) {
    throw new BuzzValidationError("role must not be empty", { field: "role" });
  }
  const d = `${agent}:${role}:${group}`;
  const tags: Tag[] = [
    ["d", d],
    ["p", agent],
    ["role", role],
    ["g", group],
  ];
  if (input.revoke === true) tags.push(["revoked", "true"]);
  return { kind: KIND.AGENT_ROLE_GRANT, tags, content: "" };
}

export function buildPersona(input: {
  readonly slug: string;
  readonly definition: Readonly<Record<string, unknown>>;
  readonly shared?: boolean;
}): UnsignedEvent {
  if (input.slug.trim().length === 0) {
    throw new BuzzValidationError("persona slug must not be empty", { field: "slug" });
  }
  const tags: Tag[] = [["d", input.slug.trim()]];
  if (input.shared === true) tags.push(["shared", "true"]);
  return {
    kind: KIND.PERSONA,
    tags,
    content: JSON.stringify(input.definition),
  };
}

export function buildAgentObserverFrame(input: {
  readonly recipientPubkey: PubkeyInput;
  readonly agentPubkey: PubkeyInput;
  readonly frame: "telemetry" | "control";
  readonly encryptedContent: string;
}): UnsignedEvent {
  if (!contentLooksLikeNip44(input.encryptedContent)) {
    throw new BuzzValidationError("observer frame content must be NIP-44 v2 ciphertext", {
      field: "encryptedContent",
    });
  }
  return {
    kind: KIND.AGENT_OBSERVER_FRAME,
    tags: [
      ["p", normalizePubkey(input.recipientPubkey, "recipientPubkey")],
      ["agent", normalizePubkey(input.agentPubkey, "agentPubkey")],
      ["frame", input.frame],
    ],
    content: input.encryptedContent,
  };
}

export function buildAgentTurnMetric(input: {
  readonly ownerPubkey: PubkeyInput;
  readonly encryptedContent: string;
}): UnsignedEvent {
  if (!contentLooksLikeNip44(input.encryptedContent)) {
    throw new BuzzValidationError("turn metric content must be NIP-44 v2 ciphertext", {
      field: "encryptedContent",
    });
  }
  return {
    kind: KIND.AGENT_TURN_METRIC,
    tags: [["p", normalizePubkey(input.ownerPubkey, "ownerPubkey")]],
    content: input.encryptedContent,
  };
}

// ── Workflows (kind:30620, 46020, 46030, 46031) ──────────────────────────────

export function buildWorkflowDef(input: {
  readonly id?: ChannelIdInput;
  readonly channelId?: ChannelIdInput;
  readonly yaml: string;
  readonly enabled?: boolean;
}): { readonly workflowId: string; readonly event: UnsignedEvent } {
  const workflowId = input.id !== undefined ? normalizeChannelId(input.id, "id") : randomUuid();
  const tags: Tag[] = [["d", workflowId]];
  if (input.channelId !== undefined) tags.push(["h", normalizeChannelId(input.channelId)]);
  if (input.enabled !== undefined) tags.push(["enabled", input.enabled ? "true" : "false"]);
  return {
    workflowId,
    event: { kind: KIND.WORKFLOW_DEF, tags, content: input.yaml },
  };
}

export function buildWorkflowTrigger(
  workflowId: ChannelIdInput,
  payload?: Readonly<Record<string, unknown>>,
): UnsignedEvent {
  return {
    kind: KIND.WORKFLOW_TRIGGER,
    tags: [["workflow", normalizeChannelId(workflowId, "workflowId")]],
    content: payload !== undefined ? JSON.stringify(payload) : "",
  };
}

export function buildWorkflowApproval(input: {
  readonly workflowId: ChannelIdInput;
  readonly runId: string;
  readonly stepId?: string;
  readonly approved: boolean;
  readonly note?: string;
}): UnsignedEvent {
  const tags: Tag[] = [
    ["workflow", normalizeChannelId(input.workflowId, "workflowId")],
    ["run", input.runId],
  ];
  if (input.stepId !== undefined) tags.push(["step", input.stepId]);
  return {
    kind: input.approved ? KIND.APPROVAL_GRANT : KIND.APPROVAL_DENY,
    tags,
    content: input.note ?? "",
  };
}

// ── Git (NIP-34 & NIP-GG) ────────────────────────────────────────────────────

const COMMIT_HEX_RE = /^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/;
const REPO_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;

export function validateRepoId(repoId: string): void {
  if (!REPO_ID_RE.test(repoId) || repoId.startsWith(".") || repoId.includes("..")) {
    throw new BuzzValidationError(
      "repoId must match [a-zA-Z0-9._-]{1,64}, not start with '.', and not contain '..'",
      { field: "repoId" },
    );
  }
}

export function buildRepoAnnouncement(input: {
  readonly repoId: string;
  readonly name?: string;
  readonly description?: string;
  readonly cloneUrls?: readonly string[];
  readonly webUrls?: readonly string[];
  readonly channelId?: ChannelIdInput;
  readonly extraTags?: readonly Tag[];
}): UnsignedEvent {
  validateRepoId(input.repoId);
  const tags: Tag[] = [["d", input.repoId]];
  if (input.name !== undefined) tags.push(["name", input.name]);
  if (input.description !== undefined) tags.push(["description", input.description]);
  if (input.cloneUrls !== undefined) {
    for (const url of input.cloneUrls) tags.push(["clone", url]);
  }
  if (input.webUrls !== undefined) {
    for (const url of input.webUrls) tags.push(["web", url]);
  }
  if (input.channelId !== undefined) {
    tags.push(["buzz-channel", normalizeChannelId(input.channelId)]);
  }
  if (input.extraTags !== undefined) {
    for (const t of input.extraTags) tags.push([...t]);
  }
  return { kind: KIND.GIT_REPO_ANNOUNCEMENT, tags, content: "" };
}

export function buildGitPullRequest(input: {
  readonly repoCoord: string;
  readonly subject: string;
  readonly body: string;
  readonly commit: string;
  readonly cloneUrl?: string;
  readonly branchName?: string;
  readonly mergeBase?: string;
  readonly labels?: readonly string[];
}): UnsignedEvent {
  if (!COMMIT_HEX_RE.test(input.commit)) {
    throw new BuzzValidationError("commit must be a 40-char SHA-1 or 64-char SHA-256 hex string", {
      field: "commit",
    });
  }
  const tags: Tag[] = [
    ["a", input.repoCoord],
    ["subject", input.subject],
    ["c", input.commit.toLowerCase()],
  ];
  if (input.cloneUrl !== undefined) tags.push(["clone", input.cloneUrl]);
  if (input.branchName !== undefined) tags.push(["branch-name", input.branchName]);
  if (input.mergeBase !== undefined) {
    if (!COMMIT_HEX_RE.test(input.mergeBase)) {
      throw new BuzzValidationError("mergeBase must be a full commit hex", { field: "mergeBase" });
    }
    tags.push(["merge-base", input.mergeBase.toLowerCase()]);
  }
  if (input.labels !== undefined) {
    for (const label of input.labels) tags.push(["t", label]);
  }
  return { kind: KIND.GIT_PULL_REQUEST, tags, content: input.body };
}

export function buildGitPrUpdate(input: {
  readonly prEventId: EventIdInput;
  readonly repoCoord: string;
  readonly commit: string;
  readonly mergeBase?: string;
  readonly comment?: string;
}): UnsignedEvent {
  if (!COMMIT_HEX_RE.test(input.commit)) {
    throw new BuzzValidationError("commit must be a full commit hex", { field: "commit" });
  }
  const tags: Tag[] = [
    ["E", normalizeEventId(input.prEventId, "prEventId")],
    ["a", input.repoCoord],
    ["c", input.commit.toLowerCase()],
  ];
  if (input.mergeBase !== undefined) tags.push(["merge-base", input.mergeBase.toLowerCase()]);
  return { kind: KIND.GIT_PR_UPDATE, tags, content: input.comment ?? "" };
}

export function buildGitIssue(input: {
  readonly repoCoord: string;
  readonly subject: string;
  readonly body: string;
  readonly labels?: readonly string[];
}): UnsignedEvent {
  const tags: Tag[] = [
    ["a", input.repoCoord],
    ["subject", input.subject],
  ];
  if (input.labels !== undefined) {
    for (const label of input.labels) tags.push(["t", label]);
  }
  return { kind: KIND.GIT_ISSUE, tags, content: input.body };
}

export function buildGitPatch(input: {
  readonly repoCoord: string;
  readonly patch: string;
  readonly commit?: string;
  readonly parentCommit?: string;
  readonly rootPatchId?: EventIdInput;
}): UnsignedEvent {
  const tags: Tag[] = [["a", input.repoCoord]];
  if (input.commit !== undefined) {
    if (!COMMIT_HEX_RE.test(input.commit)) {
      throw new BuzzValidationError("commit must be a full commit hex", { field: "commit" });
    }
    tags.push(["commit", input.commit.toLowerCase()]);
  }
  if (input.parentCommit !== undefined) {
    if (!COMMIT_HEX_RE.test(input.parentCommit)) {
      throw new BuzzValidationError("parentCommit must be a full commit hex", {
        field: "parentCommit",
      });
    }
    tags.push(["parent-commit", input.parentCommit.toLowerCase()]);
  }
  if (input.rootPatchId !== undefined) {
    tags.push(["e", normalizeEventId(input.rootPatchId, "rootPatchId"), "", "root"]);
  }
  return { kind: KIND.GIT_PATCH, tags, content: input.patch };
}

export type GitStatusValue = "open" | "merged" | "closed" | "draft";

export function buildGitStatus(input: {
  readonly targetEventId: EventIdInput;
  readonly repoCoord: string;
  readonly status: GitStatusValue;
  readonly mergeCommit?: string;
  readonly comment?: string;
}): UnsignedEvent {
  const kindMap: Record<GitStatusValue, number> = {
    open: KIND.GIT_STATUS_OPEN,
    merged: KIND.GIT_STATUS_MERGED,
    closed: KIND.GIT_STATUS_CLOSED,
    draft: KIND.GIT_STATUS_DRAFT,
  };
  const tags: Tag[] = [
    ["e", normalizeEventId(input.targetEventId, "targetEventId"), "", "root"],
    ["a", input.repoCoord],
  ];
  if (input.mergeCommit !== undefined) {
    if (!COMMIT_HEX_RE.test(input.mergeCommit)) {
      throw new BuzzValidationError("mergeCommit must be a full commit hex", {
        field: "mergeCommit",
      });
    }
    tags.push(["merge-commit", input.mergeCommit.toLowerCase()]);
  }
  return { kind: kindMap[input.status], tags, content: input.comment ?? "" };
}

// ── Moderation (Non-deduped commands: 9040–9044) ─────────────────────────────

export function buildModerationBan(targetPubkey: PubkeyInput, reason?: string): UnsignedEvent {
  return {
    kind: KIND.MODERATION_BAN,
    tags: [["p", normalizePubkey(targetPubkey, "targetPubkey")]],
    content: reason ?? "",
  };
}

export function buildModerationUnban(targetPubkey: PubkeyInput): UnsignedEvent {
  return {
    kind: KIND.MODERATION_UNBAN,
    tags: [["p", normalizePubkey(targetPubkey, "targetPubkey")]],
    content: "",
  };
}

export function buildModerationTimeout(input: {
  readonly targetPubkey: PubkeyInput;
  readonly durationSeconds: number;
  readonly reason?: string;
}): UnsignedEvent {
  if (!Number.isInteger(input.durationSeconds) || input.durationSeconds <= 0) {
    throw new BuzzValidationError("durationSeconds must be a positive integer", {
      field: "durationSeconds",
    });
  }
  return {
    kind: KIND.MODERATION_TIMEOUT,
    tags: [
      ["p", normalizePubkey(input.targetPubkey, "targetPubkey")],
      ["duration", String(input.durationSeconds)],
    ],
    content: input.reason ?? "",
  };
}

export function buildModerationUntimeout(targetPubkey: PubkeyInput): UnsignedEvent {
  return {
    kind: KIND.MODERATION_UNTIMEOUT,
    tags: [["p", normalizePubkey(targetPubkey, "targetPubkey")]],
    content: "",
  };
}

export function buildModerationResolveReport(input: {
  readonly reportId: EventIdInput;
  readonly resolution: "resolved" | "dismissed";
  readonly note?: string;
}): UnsignedEvent {
  return {
    kind: KIND.MODERATION_RESOLVE_REPORT,
    tags: [
      ["e", normalizeEventId(input.reportId, "reportId")],
      ["resolution", input.resolution],
    ],
    content: input.note ?? "",
  };
}

// ── Huddles (48100–48106, 24810) ─────────────────────────────────────────────

export function buildHuddleEvent(
  kind:
    | typeof KIND.HUDDLE_STARTED
    | typeof KIND.HUDDLE_PARTICIPANT_JOINED
    | typeof KIND.HUDDLE_PARTICIPANT_LEFT
    | typeof KIND.HUDDLE_ENDED
    | typeof KIND.HUDDLE_LIVENESS
    | typeof KIND.HUDDLE_GUIDELINES
    | typeof KIND.HUDDLE_REACTION,
  channelId: ChannelIdInput,
  content: string = "",
  extraTags?: readonly Tag[],
): UnsignedEvent {
  const tags: Tag[] = [["h", normalizeChannelId(channelId)]];
  if (extraTags !== undefined) {
    for (const t of extraTags) tags.push([...t]);
  }
  return { kind, tags, content };
}

// ── Auth Events (NIP-42, NIP-98, Blossom BUD-01/02) ──────────────────────────

/** Build a NIP-42 WebSocket authentication event (`kind:22242`). */
export function buildNip42AuthEvent(input: {
  readonly relayUrl: string;
  readonly challenge: string;
  readonly authTag?: Tag;
  readonly createdAt?: number;
}): UnsignedEvent {
  const tags: Tag[] = [
    ["relay", input.relayUrl],
    ["challenge", input.challenge],
  ];
  if (input.authTag !== undefined) tags.push([...input.authTag]);
  return {
    kind: KIND.AUTH,
    ...(input.createdAt !== undefined ? { created_at: input.createdAt } : {}),
    tags,
    content: "",
  };
}

/** Build a NIP-98 HTTP authentication event (`kind:27235`) with fresh replay nonce. */
export function buildNip98AuthEvent(input: {
  readonly url: string;
  readonly method: string;
  readonly payloadSha256?: Sha256Hex;
  readonly nonce?: string;
  readonly createdAt?: number;
}): UnsignedEvent {
  const tags: Tag[] = [
    ["u", input.url],
    ["method", input.method.toUpperCase()],
  ];
  if (input.payloadSha256 !== undefined) {
    tags.push(["payload", normalizeSha256(input.payloadSha256, "payloadSha256")]);
  }
  tags.push(["nonce", input.nonce ?? randomUuid()]);
  return {
    kind: KIND.HTTP_AUTH,
    ...(input.createdAt !== undefined ? { created_at: input.createdAt } : {}),
    tags,
    content: "",
  };
}

/** Build a Blossom BUD-01/02 auth event (`kind:24242`). */
export function buildBlossomAuthEvent(input: {
  readonly verb: "get" | "upload" | "delete" | "list";
  readonly serverAuthority: string;
  readonly sha256?: Sha256Hex;
  readonly usage?: string;
  readonly expirationSec?: number;
  readonly nowSec?: number;
}): UnsignedEvent {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const exp = input.expirationSec ?? nowSec + 60;
  const tags: Tag[] = [["t", input.verb]];
  if (input.sha256 !== undefined) {
    tags.push(["x", normalizeSha256(input.sha256, "sha256")]);
  }
  tags.push(["expiration", String(exp)]);
  tags.push(["server", input.serverAuthority]);
  if (input.usage !== undefined) {
    tags.push(["usage", input.usage]);
  }
  const content = input.verb === "upload" ? "Upload file" : "Get media";
  return {
    kind: KIND.BLOSSOM_AUTH,
    created_at: nowSec,
    tags,
    content,
  };
}
