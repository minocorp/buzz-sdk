import { utf8ToBytes } from "@noble/hashes/utils";
import {
  BuzzAuthError,
  BuzzConflictError,
  BuzzTransportError,
  BuzzValidationError,
} from "../errors.js";
import {
  normalizeChannelId,
  normalizeEventId,
  normalizeSecp256k1Pubkey,
} from "../protocol/crypto.js";
import { validateEngramSlug } from "../protocol/nip-ae.js";
import type { ChannelId, EventIdHex, NostrEvent, PubkeyHex, Sha256Hex } from "../protocol/types.js";

export const BROKER_REQUEST_TYPE = "broker_request";
export const BROKER_RESULT_TYPE = "broker_result";
export const BROKER_PROTOCOL_VERSION = 1;
export const BROKER_ACTION_PATH = "/v1/action";
export const BROKER_CREDENTIAL_HEADER = "Authorization";
export const MAX_REQUEST_ID_LEN = 128;
export const BROKER_MAX_CONTENT_BYTES: number = 64 * 1024;
export const BROKER_MAX_MENTIONS = 50;
export const BROKER_MAX_PAGE_LIMIT = 500;
export const BROKER_DEFAULT_PAGE_LIMIT = 100;

export type BrokerActionName =
  | "channel.read"
  | "message.post"
  | "message.reply"
  | "reaction.add"
  | "profile.set"
  | "storage.address"
  | "agents.create"
  | "agents.update"
  | "agents.delete";

export const BROKER_ACTIONS: readonly BrokerActionName[] = [
  "agents.create",
  "agents.delete",
  "agents.update",
  "channel.read",
  "message.post",
  "message.reply",
  "profile.set",
  "reaction.add",
  "storage.address",
];

export type BrokerActionArgs =
  | {
      readonly action: "channel.read";
      readonly args: {
        readonly channelId: ChannelId;
        readonly threadRootId?: EventIdHex;
        readonly mentionsOnly?: boolean;
        readonly cursor?: string;
        readonly limit?: number;
      };
    }
  | {
      readonly action: "message.post";
      readonly args: {
        readonly channelId: ChannelId;
        readonly content: string;
        readonly mentions?: readonly PubkeyHex[];
      };
    }
  | {
      readonly action: "message.reply";
      readonly args: {
        readonly channelId: ChannelId;
        readonly parentEventId: EventIdHex;
        readonly rootEventId?: EventIdHex;
        readonly content: string;
        readonly mentions?: readonly PubkeyHex[];
        readonly broadcast?: boolean;
      };
    }
  | {
      readonly action: "reaction.add";
      readonly args: {
        readonly channelId: ChannelId;
        readonly eventId: EventIdHex;
        readonly emoji: string;
      };
    }
  | {
      readonly action: "profile.set";
      readonly args: {
        readonly displayName?: string;
        readonly about?: string;
        readonly picture?: string;
      };
    }
  | {
      readonly action: "storage.address";
      readonly args: {
        readonly slug: string;
      };
    }
  | {
      readonly action: "agents.create";
      readonly args: {
        readonly name: string;
        readonly systemPrompt?: string;
        readonly model?: string;
        readonly provider?: string;
        readonly runtime?: string;
        readonly respondTo?: "owner-only" | "anyone";
      };
    }
  | {
      readonly action: "agents.update";
      readonly args: {
        readonly target: PubkeyHex;
        readonly name?: string;
        readonly systemPrompt?: string;
        readonly model?: string;
        readonly provider?: string;
        readonly runtime?: string;
        readonly respondTo?: "owner-only" | "anyone";
      };
    }
  | {
      readonly action: "agents.delete";
      readonly args: {
        readonly target: PubkeyHex;
      };
    };

export interface BrokerRequestEnvelope {
  readonly type: typeof BROKER_REQUEST_TYPE;
  readonly protocolVersion: typeof BROKER_PROTOCOL_VERSION;
  readonly requestId: string;
  readonly actionVersion: 1;
  readonly action: BrokerActionName;
  readonly args: Record<string, unknown>;
}

export interface BrokerErrorPayload {
  readonly code: string;
  readonly message: string;
  readonly retryAfterSeconds?: number;
}

export interface BrokerResponseEnvelope {
  readonly type: typeof BROKER_RESULT_TYPE;
  readonly protocolVersion: typeof BROKER_PROTOCOL_VERSION;
  readonly requestId: string;
  readonly replayed?: boolean;
  readonly ok: boolean;
  readonly outcome?: Record<string, unknown>;
  readonly error?: BrokerErrorPayload;
}

/** Validate printable-ASCII-no-space `requestId` (1..=128 bytes). */
export function validateBrokerRequestId(requestId: string): void {
  if (requestId.length === 0) {
    throw new BuzzValidationError("requestId must not be empty", { field: "requestId" });
  }
  if (requestId.length > MAX_REQUEST_ID_LEN) {
    throw new BuzzValidationError(`requestId exceeds ${MAX_REQUEST_ID_LEN} bytes`, {
      field: "requestId",
    });
  }
  for (let i = 0; i < requestId.length; i++) {
    const code = requestId.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) {
      throw new BuzzValidationError(
        `requestId must be printable ASCII without spaces (bad char at ${i})`,
        { field: "requestId" },
      );
    }
  }
}

/** Reject `null` anywhere in an object tree (Broker Contract: omission is the only spelling of absence). */
function rejectNullDeep(value: unknown, path: string): void {
  if (value === null) {
    throw new BuzzValidationError(`explicit null is forbidden at ${path}`, { field: path });
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      rejectNullDeep(value[i], `${path}[${i}]`);
    }
  } else if (typeof value === "object" && value !== undefined) {
    for (const [k, v] of Object.entries(value)) {
      rejectNullDeep(v, `${path}.${k}`);
    }
  }
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  label: string,
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new BuzzValidationError(`unknown field "${key}" in ${label}`, { field: key });
    }
  }
}

function assertObject(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new BuzzValidationError(`${label} must be a JSON object`, { field: label });
  }
  return value as Record<string, unknown>;
}

function normalizeActionArgs(
  action: BrokerActionName,
  rawArgs: Record<string, unknown>,
): Record<string, unknown> {
  rejectNullDeep(rawArgs, "args");
  switch (action) {
    case "channel.read": {
      assertAllowedKeys(
        rawArgs,
        new Set(["channelId", "threadRootId", "mentionsOnly", "cursor", "limit"]),
        "channel.read.args",
      );
      if (typeof rawArgs.channelId !== "string") {
        throw new BuzzValidationError("channelId must be a string", { field: "channelId" });
      }
      const out: Record<string, unknown> = {
        channelId: normalizeChannelId(rawArgs.channelId),
      };
      if (rawArgs.threadRootId !== undefined) {
        if (typeof rawArgs.threadRootId !== "string") {
          throw new BuzzValidationError("threadRootId must be a string");
        }
        out.threadRootId = normalizeEventId(rawArgs.threadRootId, "threadRootId");
      }
      if (rawArgs.mentionsOnly !== undefined) {
        if (typeof rawArgs.mentionsOnly !== "boolean") {
          throw new BuzzValidationError("mentionsOnly must be a boolean");
        }
        if (rawArgs.mentionsOnly) out.mentionsOnly = true;
      }
      if (rawArgs.cursor !== undefined) {
        if (typeof rawArgs.cursor !== "string" || rawArgs.cursor.length > 256) {
          throw new BuzzValidationError("cursor must be a string <= 256 chars");
        }
        out.cursor = rawArgs.cursor;
      }
      if (rawArgs.limit !== undefined) {
        if (
          typeof rawArgs.limit !== "number" ||
          !Number.isInteger(rawArgs.limit) ||
          rawArgs.limit < 1 ||
          rawArgs.limit > BROKER_MAX_PAGE_LIMIT
        ) {
          throw new BuzzValidationError(`limit must be integer 1..=${BROKER_MAX_PAGE_LIMIT}`);
        }
        out.limit = rawArgs.limit;
      }
      return out;
    }
    case "message.post": {
      assertAllowedKeys(
        rawArgs,
        new Set(["channelId", "content", "mentions"]),
        "message.post.args",
      );
      if (typeof rawArgs.channelId !== "string" || typeof rawArgs.content !== "string") {
        throw new BuzzValidationError("channelId and content must be strings");
      }
      if (utf8ToBytes(rawArgs.content).length > BROKER_MAX_CONTENT_BYTES) {
        throw new BuzzValidationError("content exceeds 64 KiB");
      }
      const out: Record<string, unknown> = {
        channelId: normalizeChannelId(rawArgs.channelId),
        content: rawArgs.content,
      };
      if (rawArgs.mentions !== undefined) {
        if (!Array.isArray(rawArgs.mentions) || rawArgs.mentions.length > BROKER_MAX_MENTIONS) {
          throw new BuzzValidationError(
            `mentions must be an array of at most ${BROKER_MAX_MENTIONS} pubkeys`,
          );
        }
        out.mentions = rawArgs.mentions.map((m) => {
          if (typeof m !== "string") throw new BuzzValidationError("mention must be a string");
          return normalizeSecp256k1Pubkey(m, "mention");
        });
      }
      return out;
    }
    case "message.reply": {
      assertAllowedKeys(
        rawArgs,
        new Set(["channelId", "parentEventId", "rootEventId", "content", "mentions", "broadcast"]),
        "message.reply.args",
      );
      if (
        typeof rawArgs.channelId !== "string" ||
        typeof rawArgs.parentEventId !== "string" ||
        typeof rawArgs.content !== "string"
      ) {
        throw new BuzzValidationError("channelId, parentEventId, and content must be strings");
      }
      if (utf8ToBytes(rawArgs.content).length > BROKER_MAX_CONTENT_BYTES) {
        throw new BuzzValidationError("content exceeds 64 KiB");
      }
      const out: Record<string, unknown> = {
        channelId: normalizeChannelId(rawArgs.channelId),
        parentEventId: normalizeEventId(rawArgs.parentEventId, "parentEventId"),
        content: rawArgs.content,
      };
      if (rawArgs.rootEventId !== undefined) {
        if (typeof rawArgs.rootEventId !== "string") {
          throw new BuzzValidationError("rootEventId must be a string");
        }
        out.rootEventId = normalizeEventId(rawArgs.rootEventId, "rootEventId");
      }
      if (rawArgs.mentions !== undefined) {
        if (!Array.isArray(rawArgs.mentions) || rawArgs.mentions.length > BROKER_MAX_MENTIONS) {
          throw new BuzzValidationError(
            `mentions must be an array of at most ${BROKER_MAX_MENTIONS} pubkeys`,
          );
        }
        out.mentions = rawArgs.mentions.map((m) => {
          if (typeof m !== "string") throw new BuzzValidationError("mention must be a string");
          return normalizeSecp256k1Pubkey(m, "mention");
        });
      }
      if (rawArgs.broadcast !== undefined) {
        if (typeof rawArgs.broadcast !== "boolean") {
          throw new BuzzValidationError("broadcast must be a boolean");
        }
        if (rawArgs.broadcast) out.broadcast = true;
      }
      return out;
    }
    case "reaction.add": {
      assertAllowedKeys(rawArgs, new Set(["channelId", "eventId", "emoji"]), "reaction.add.args");
      if (
        typeof rawArgs.channelId !== "string" ||
        typeof rawArgs.eventId !== "string" ||
        typeof rawArgs.emoji !== "string"
      ) {
        throw new BuzzValidationError("channelId, eventId, and emoji must be strings");
      }
      if (rawArgs.emoji.length === 0 || rawArgs.emoji.length > 66) {
        throw new BuzzValidationError("emoji must be 1..=66 characters");
      }
      return {
        channelId: normalizeChannelId(rawArgs.channelId),
        eventId: normalizeEventId(rawArgs.eventId, "eventId"),
        emoji: rawArgs.emoji,
      };
    }
    case "profile.set": {
      assertAllowedKeys(rawArgs, new Set(["displayName", "about", "picture"]), "profile.set.args");
      const out: Record<string, unknown> = {};
      if (rawArgs.displayName !== undefined) {
        if (typeof rawArgs.displayName !== "string" || rawArgs.displayName.length > 120) {
          throw new BuzzValidationError("displayName must be <= 120 chars");
        }
        out.displayName = rawArgs.displayName;
      }
      if (rawArgs.about !== undefined) {
        if (typeof rawArgs.about !== "string" || rawArgs.about.length > 2000) {
          throw new BuzzValidationError("about must be <= 2000 chars");
        }
        out.about = rawArgs.about;
      }
      if (rawArgs.picture !== undefined) {
        if (typeof rawArgs.picture !== "string")
          throw new BuzzValidationError("picture must be a string");
        out.picture = rawArgs.picture;
      }
      return out;
    }
    case "storage.address": {
      assertAllowedKeys(rawArgs, new Set(["slug"]), "storage.address.args");
      if (typeof rawArgs.slug !== "string") throw new BuzzValidationError("slug must be a string");
      validateEngramSlug(rawArgs.slug);
      return { slug: rawArgs.slug };
    }
    case "agents.create": {
      assertAllowedKeys(
        rawArgs,
        new Set(["name", "systemPrompt", "model", "provider", "runtime", "respondTo"]),
        "agents.create.args",
      );
      if (
        typeof rawArgs.name !== "string" ||
        rawArgs.name.trim().length === 0 ||
        rawArgs.name.length > 120
      ) {
        throw new BuzzValidationError("name must be 1..=120 chars");
      }
      const out: Record<string, unknown> = { name: rawArgs.name };
      if (rawArgs.systemPrompt !== undefined) {
        if (typeof rawArgs.systemPrompt !== "string" || rawArgs.systemPrompt.length > 20_000) {
          throw new BuzzValidationError("systemPrompt must be <= 20000 chars");
        }
        out.systemPrompt = rawArgs.systemPrompt;
      }
      for (const scalar of ["model", "provider", "runtime"] as const) {
        const val = rawArgs[scalar];
        if (val !== undefined) {
          if (typeof val !== "string" || val.length > 300) {
            throw new BuzzValidationError(`${scalar} must be <= 300 chars`);
          }
          out[scalar] = val;
        }
      }
      if (rawArgs.respondTo !== undefined) {
        if (rawArgs.respondTo !== "owner-only" && rawArgs.respondTo !== "anyone") {
          throw new BuzzValidationError("respondTo must be 'owner-only' or 'anyone'");
        }
        out.respondTo = rawArgs.respondTo;
      }
      return out;
    }
    case "agents.update": {
      assertAllowedKeys(
        rawArgs,
        new Set(["target", "name", "systemPrompt", "model", "provider", "runtime", "respondTo"]),
        "agents.update.args",
      );
      if (typeof rawArgs.target !== "string") {
        throw new BuzzValidationError("target must be a pubkey string");
      }
      const out: Record<string, unknown> = {
        target: normalizeSecp256k1Pubkey(rawArgs.target, "target"),
      };
      if (rawArgs.name !== undefined) {
        if (typeof rawArgs.name !== "string" || rawArgs.name.length > 120) {
          throw new BuzzValidationError("name must be <= 120 chars");
        }
        out.name = rawArgs.name;
      }
      if (rawArgs.systemPrompt !== undefined) {
        if (typeof rawArgs.systemPrompt !== "string" || rawArgs.systemPrompt.length > 20_000) {
          throw new BuzzValidationError("systemPrompt must be <= 20000 chars");
        }
        out.systemPrompt = rawArgs.systemPrompt;
      }
      for (const scalar of ["model", "provider", "runtime"] as const) {
        const val = rawArgs[scalar];
        if (val !== undefined) {
          if (typeof val !== "string" || val.length > 300) {
            throw new BuzzValidationError(`${scalar} must be <= 300 chars`);
          }
          out[scalar] = val;
        }
      }
      if (rawArgs.respondTo !== undefined) {
        if (rawArgs.respondTo !== "owner-only" && rawArgs.respondTo !== "anyone") {
          throw new BuzzValidationError("respondTo must be 'owner-only' or 'anyone'");
        }
        out.respondTo = rawArgs.respondTo;
      }
      return out;
    }
    case "agents.delete": {
      assertAllowedKeys(rawArgs, new Set(["target"]), "agents.delete.args");
      if (typeof rawArgs.target !== "string") {
        throw new BuzzValidationError("target must be a pubkey string");
      }
      return { target: normalizeSecp256k1Pubkey(rawArgs.target, "target") };
    }
  }
}

/**
 * Frozen, normalized broker request bytes ready to transmit (and safe to retry verbatim
 * under the same `requestId` idempotency key).
 */
export class PreparedBrokerRequest {
  readonly envelope: BrokerRequestEnvelope;
  readonly body: string;

  constructor(envelope: BrokerRequestEnvelope) {
    this.envelope = Object.freeze(envelope);
    this.body = JSON.stringify(envelope);
  }
}

/** Strictly parse, validate, normalize, and freeze a broker request (rejects nulls and unknown fields). */
export function prepareBrokerRequest(input: {
  readonly requestId: string;
  readonly action: BrokerActionName;
  readonly args: Record<string, unknown>;
  readonly type?: string;
  readonly protocolVersion?: number;
  readonly actionVersion?: number;
}): PreparedBrokerRequest {
  rejectNullDeep(input, "request");
  if (input.type !== undefined && input.type !== BROKER_REQUEST_TYPE) {
    throw new BuzzValidationError(`type must be "${BROKER_REQUEST_TYPE}"`, { field: "type" });
  }
  if (input.protocolVersion !== undefined && input.protocolVersion !== BROKER_PROTOCOL_VERSION) {
    throw new BuzzValidationError(`unsupported protocolVersion ${input.protocolVersion}`);
  }
  if (input.actionVersion !== undefined && input.actionVersion !== 1) {
    throw new BuzzValidationError(`unsupported actionVersion ${input.actionVersion}`);
  }
  validateBrokerRequestId(input.requestId);
  if (!BROKER_ACTIONS.includes(input.action)) {
    throw new BuzzValidationError(`unknown broker action "${String(input.action)}"`);
  }
  const normalizedArgs = normalizeActionArgs(input.action, assertObject(input.args, "args"));
  return new PreparedBrokerRequest({
    type: BROKER_REQUEST_TYPE,
    protocolVersion: BROKER_PROTOCOL_VERSION,
    requestId: input.requestId,
    actionVersion: 1,
    action: input.action,
    args: normalizedArgs,
  });
}

/** Parse and strictly validate an incoming raw JSON broker request string (for host implementations). */
export function parseBrokerRequestJson(rawJson: string): PreparedBrokerRequest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new BuzzValidationError("Invalid broker request JSON", { cause: err });
  }
  const obj = assertObject(parsed, "request");
  rejectNullDeep(obj, "request");
  assertAllowedKeys(
    obj,
    new Set(["type", "protocolVersion", "requestId", "actionVersion", "action", "args"]),
    "request",
  );
  if (obj.type !== BROKER_REQUEST_TYPE) {
    throw new BuzzValidationError(`broker request type must be "${BROKER_REQUEST_TYPE}"`);
  }
  if (obj.protocolVersion !== BROKER_PROTOCOL_VERSION) {
    throw new BuzzValidationError(`unsupported broker protocolVersion`);
  }
  if (obj.actionVersion !== 1) {
    throw new BuzzValidationError(`unsupported broker actionVersion`);
  }
  if (typeof obj.requestId !== "string" || typeof obj.action !== "string") {
    throw new BuzzValidationError("requestId and action must be strings");
  }
  return prepareBrokerRequest({
    requestId: obj.requestId,
    action: obj.action as BrokerActionName,
    args: assertObject(obj.args, "args"),
  });
}

export interface BrokerClientOptions {
  readonly baseUrl: string;
  readonly credential: string;
  readonly fetch?: typeof globalThis.fetch;
  readonly timeoutMs?: number;
}

export interface BrokerClient {
  execute(
    request: PreparedBrokerRequest,
    options?: { readonly signal?: AbortSignal },
  ): Promise<BrokerResponseEnvelope>;
}

/** HTTP client for the Buzz Agent Broker contract (`POST /v1/action`). */
export function createBrokerClient(options: BrokerClientOptions): BrokerClient {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const endpoint = `${options.baseUrl.replace(/\/+$/, "")}${BROKER_ACTION_PATH}`;
  const timeoutMs = options.timeoutMs ?? 15_000;

  return {
    async execute(
      request: PreparedBrokerRequest,
      callOpts?: { readonly signal?: AbortSignal },
    ): Promise<BrokerResponseEnvelope> {
      const controller = new AbortController();
      const timer = setTimeout(
        () => controller.abort(new Error("Broker request timed out")),
        timeoutMs,
      );
      const signal =
        callOpts?.signal !== undefined
          ? AbortSignal.any([callOpts.signal, controller.signal])
          : controller.signal;
      try {
        const res = await fetchFn(endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            [BROKER_CREDENTIAL_HEADER]: `Bearer ${options.credential}`,
          },
          body: request.body,
          signal,
        });
        const text = await res.text();
        if (res.status === 401 || res.status === 403) {
          throw new BuzzAuthError(`Broker authentication failed (${res.status}): ${text}`, {
            status: res.status,
          });
        }
        if (res.status === 409) {
          throw new BuzzConflictError(`Broker requestId conflict: ${text}`, { status: 409 });
        }
        if (!res.ok) {
          throw new BuzzTransportError(`Broker HTTP ${res.status}: ${text}`, {
            status: res.status,
          });
        }
        const parsed = JSON.parse(text) as BrokerResponseEnvelope;
        if (parsed.requestId !== request.envelope.requestId) {
          throw new BuzzTransportError(
            `Broker response requestId mismatch (expected ${request.envelope.requestId}, got ${parsed.requestId})`,
          );
        }
        return parsed;
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

export type BrokerStorageAddressOutcome = Readonly<{
  slug: string;
  dTag: Sha256Hex;
}>;

export type BrokerMessagePageOutcome = Readonly<{
  events: readonly NostrEvent[];
  nextCursor?: string;
}>;
