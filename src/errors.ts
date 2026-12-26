import type { EventIdHex, NostrEvent, RejectionPrefix } from "./protocol/types.js";

export type BuzzErrorCode =
  | "VALIDATION"
  | "CAPABILITY"
  | "AUTH"
  | "PERMISSION"
  | "REJECTED"
  | "CONFLICT"
  | "RATE_LIMITED"
  | "NOT_SENT"
  | "NOT_CONNECTED"
  | "TRANSPORT"
  | "DELIVERY_UNKNOWN";

export interface BuzzErrorOptions {
  readonly code: BuzzErrorCode;
  readonly retryable?: boolean;
  readonly status?: number;
  readonly cause?: unknown;
}

/**
 * Base error class for every error thrown by `buzz-sdk`.
 */
export class BuzzError extends Error {
  readonly code: BuzzErrorCode;
  readonly retryable: boolean;
  readonly status?: number;

  constructor(message: string, options: BuzzErrorOptions) {
    super(message, options.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = new.target.name;
    this.code = options.code;
    this.retryable = options.retryable ?? false;
    if (options.status !== undefined) {
      this.status = options.status;
    }
  }
}

/** Client-side input validation failed before any network I/O. */
export class BuzzValidationError extends BuzzError {
  readonly field?: string;

  constructor(message: string, options?: { readonly field?: string; readonly cause?: unknown }) {
    super(message, {
      code: "VALIDATION",
      retryable: false,
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
    if (options?.field !== undefined) {
      this.field = options.field;
    }
  }
}

/** The connected relay does not advertise a required NIP-11 extension or capability. */
export class BuzzCapabilityError extends BuzzError {
  readonly capability: string;

  constructor(capability: string, message?: string) {
    super(message ?? `Relay does not advertise required capability "${capability}"`, {
      code: "CAPABILITY",
      retryable: false,
    });
    this.capability = capability;
  }
}

/** Authentication failed (NIP-42, NIP-98, NIP-FI, NIP-OA, or local Desktop provider). */
export class BuzzAuthError extends BuzzError {
  constructor(message: string, options?: { readonly status?: number; readonly cause?: unknown }) {
    super(message, {
      code: "AUTH",
      retryable: false,
      ...(options?.status !== undefined ? { status: options.status } : {}),
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
  }
}

/** Authenticated caller lacks permission for the requested channel or operation. */
export class BuzzPermissionError extends BuzzError {
  readonly eventId?: EventIdHex;

  constructor(
    message: string,
    options?: {
      readonly status?: number;
      readonly eventId?: EventIdHex;
      readonly cause?: unknown;
    },
  ) {
    super(message, {
      code: "PERMISSION",
      retryable: false,
      ...(options?.status !== undefined ? { status: options.status } : {}),
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
    if (options?.eventId !== undefined) {
      this.eventId = options.eventId;
    }
  }
}

/** Relay explicitly rejected an event; guaranteed not stored. */
export class BuzzRejectedError extends BuzzError {
  readonly eventId: EventIdHex;
  readonly prefix: RejectionPrefix;
  readonly reason: string;

  constructor(
    message: string,
    options: {
      readonly eventId: EventIdHex;
      readonly prefix: RejectionPrefix;
      readonly reason: string;
      readonly status?: number;
      readonly cause?: unknown;
    },
  ) {
    super(message, {
      code: "REJECTED",
      retryable: false,
      ...(options.status !== undefined ? { status: options.status } : {}),
      ...(options.cause !== undefined ? { cause: options.cause } : {}),
    });
    this.eventId = options.eventId;
    this.prefix = options.prefix;
    this.reason = options.reason;
  }
}

/** Optimistic concurrency or idempotency conflict (e.g. HTTP 409 Canvas CAS or Engram patch). */
export class BuzzConflictError extends BuzzError {
  readonly eventId?: EventIdHex;

  constructor(
    message: string,
    options?: {
      readonly status?: number;
      readonly eventId?: EventIdHex;
      readonly cause?: unknown;
    },
  ) {
    super(message, {
      code: "CONFLICT",
      retryable: false,
      ...(options?.status !== undefined ? { status: options.status } : {}),
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
    if (options?.eventId !== undefined) {
      this.eventId = options.eventId;
    }
  }
}

/** Relay rate limit hit (HTTP 429 or WS rate-limited); safe to retry after `retryAfterMs`. */
export class BuzzRateLimitError extends BuzzError {
  readonly retryAfterMs?: number;

  constructor(
    message: string,
    options?: {
      readonly retryAfterMs?: number;
      readonly status?: number;
      readonly cause?: unknown;
    },
  ) {
    super(message, {
      code: "RATE_LIMITED",
      retryable: true,
      ...(options?.status !== undefined ? { status: options.status } : {}),
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
    if (options?.retryAfterMs !== undefined) {
      this.retryAfterMs = options.retryAfterMs;
    }
  }
}

/**
 * Definitively failed before crossing the relay storage boundary (e.g. connect refused,
 * pre-flight AbortSignal). Guaranteed not stored; safe to retry or re-sign.
 */
export class BuzzNotSentError extends BuzzError {
  readonly delivered: false = false;

  constructor(
    message: string,
    options?: { readonly retryable?: boolean; readonly cause?: unknown },
  ) {
    super(message, {
      code: "NOT_SENT",
      retryable: options?.retryable ?? true,
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
  }
}

/** WebSocket-only operation called while the client's WebSocket session is not connected. */
export class BuzzNotConnectedError extends BuzzError {
  constructor(message?: string) {
    super(
      message ??
        "WebSocket is not connected. Call `await client.connect()` or use `connectBuzzClient()` first.",
      {
        code: "NOT_CONNECTED",
        retryable: false,
      },
    );
  }
}

/** General transport / network / protocol framing error (reads, socket drops, 5xx). */
export class BuzzTransportError extends BuzzError {
  constructor(
    message: string,
    options?: {
      readonly status?: number;
      readonly retryable?: boolean;
      readonly cause?: unknown;
    },
  ) {
    super(message, {
      code: "TRANSPORT",
      retryable: options?.retryable ?? true,
      ...(options?.status !== undefined ? { status: options.status } : {}),
      ...(options?.cause !== undefined ? { cause: options.cause } : {}),
    });
  }
}

/**
 * Ambiguous write outcome: bytes left the client (timeout, body loss, 502–504, or a
 * non-deduped command kind). The relay MAY have stored or executed `event`.
 *
 * Callers MUST NOT blindly re-sign a new event — inspect `eventId` on the relay first.
 */
export class BuzzDeliveryUnknownError extends BuzzError {
  readonly eventId: EventIdHex;
  readonly event: NostrEvent;

  constructor(
    message: string,
    options: {
      readonly event: NostrEvent;
      readonly status?: number;
      readonly cause?: unknown;
    },
  ) {
    super(message, {
      code: "DELIVERY_UNKNOWN",
      retryable: false,
      ...(options.status !== undefined ? { status: options.status } : {}),
      ...(options.cause !== undefined ? { cause: options.cause } : {}),
    });
    this.event = options.event;
    this.eventId = options.event.id;
  }
}

const KNOWN_PREFIXES: readonly RejectionPrefix[] = [
  "invalid",
  "restricted",
  "blocked",
  "duplicate",
  "conflict",
  "rate-limited",
  "auth-required",
  "error",
];

/** Parse a NIP-01 / Buzz relay rejection message into `{ prefix, reason }`. */
export function parseRejectionMessage(message: string): {
  readonly prefix: RejectionPrefix;
  readonly reason: string;
} {
  const colonIdx = message.indexOf(":");
  if (colonIdx > 0) {
    const candidate = message.slice(0, colonIdx).trim().toLowerCase();
    for (const known of KNOWN_PREFIXES) {
      if (candidate === known) {
        return {
          prefix: known,
          reason: message.slice(colonIdx + 1).trim(),
        };
      }
    }
  }
  return { prefix: "unknown", reason: message.trim() };
}

/**
 * Parse a `retry in <N>s` hint from relay 429 text, capped defensively at `maxSeconds` (default 30).
 */
export function parseRetryInSeconds(text: string, maxSeconds: number = 30): number | undefined {
  const prefix = "retry in ";
  const idx = text.indexOf(prefix);
  if (idx === -1) return undefined;
  const after = text.slice(idx + prefix.length);
  let end = 0;
  while (end < after.length) {
    const code = after.charCodeAt(end);
    if (code >= 48 && code <= 57) {
      end += 1;
    } else {
      break;
    }
  }
  if (end === 0 || after.charCodeAt(end) !== 115 /* 's' */) {
    return undefined;
  }
  const seconds = Number.parseInt(after.slice(0, end), 10);
  if (!Number.isFinite(seconds) || seconds < 0) return undefined;
  return Math.min(seconds, maxSeconds);
}

/** Extract `error` or `message` string from a JSON error body if present. */
export function extractRelayErrorMessage(body: string): string | undefined {
  try {
    const parsed: unknown = JSON.parse(body);
    if (typeof parsed === "object" && parsed !== null) {
      const record = parsed as Record<string, unknown>;
      if (typeof record.error === "string") return record.error;
      if (typeof record.message === "string") return record.message;
    }
  } catch {
    // Non-JSON body
  }
  return undefined;
}
