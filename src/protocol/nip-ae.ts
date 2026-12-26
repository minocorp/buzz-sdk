import { utf8ToBytes } from "@noble/hashes/utils";
import { BuzzValidationError } from "../errors.js";
import { hmacSha256Hex, nip44ConversationKey, nip44Decrypt, nip44Encrypt } from "./crypto.js";
import { KIND } from "./kinds.js";
import type { PubkeyInput, Sha256Hex, UnsignedEvent } from "./types.js";

export const ENGRAM_CORE_SLUG = "core";
export const ENGRAM_D_TAG_DOMAIN = "agent-memory/v1/d-tag";
export const ENGRAM_NIP44_PLAINTEXT_MAX = 65_535;
export const ENGRAM_SLUG_MAX_LEN = 255;

const MEM_PREFIX = "mem/";
const SEGMENT_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export type EngramBody =
  | Readonly<{ kind: "core"; slug: "core"; profile: string }>
  | Readonly<{ kind: "memory"; slug: string; value: string | null }>;

/** Validate a NIP-AE engram slug (`"core"` or `mem/<seg>(/<seg>)*`, <= 255 bytes). */
export function validateEngramSlug(slug: string): void {
  if (slug === ENGRAM_CORE_SLUG) return;
  const byteLen = utf8ToBytes(slug).length;
  if (byteLen > ENGRAM_SLUG_MAX_LEN) {
    throw new BuzzValidationError(
      `Invalid engram slug: length ${byteLen} exceeds ${ENGRAM_SLUG_MAX_LEN}`,
      { field: "slug" },
    );
  }
  if (!slug.startsWith(MEM_PREFIX)) {
    throw new BuzzValidationError(`Invalid engram slug: expected "core" or "mem/..."`, {
      field: "slug",
    });
  }
  const rest = slug.slice(MEM_PREFIX.length);
  if (rest.length === 0) {
    throw new BuzzValidationError("Invalid engram slug: empty after mem/", { field: "slug" });
  }
  const segments = rest.split("/");
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] ?? "";
    if (!SEGMENT_RE.test(seg)) {
      throw new BuzzValidationError(
        `Invalid engram slug segment ${i + 1} (${JSON.stringify(seg)})`,
        { field: "slug" },
      );
    }
  }
}

/** Normalize a shorthand slug (`"foo"` -> `"mem/foo"`, `"core"` unchanged) and validate it. */
export function normalizeEngramSlug(raw: string): string {
  const slug = raw === ENGRAM_CORE_SLUG || raw.startsWith(MEM_PREFIX) ? raw : `${MEM_PREFIX}${raw}`;
  validateEngramSlug(slug);
  return slug;
}

/**
 * Derive the NIP-AE `d` tag:
 * `lower_hex(HMAC-SHA256(K_c, "agent-memory/v1/d-tag" || 0x00 || slug))`.
 */
export function deriveEngramDTag(conversationKey: Uint8Array, slug: string): Sha256Hex {
  validateEngramSlug(slug);
  const domain = utf8ToBytes(ENGRAM_D_TAG_DOMAIN);
  const slugBytes = utf8ToBytes(slug);
  const input = new Uint8Array(domain.length + 1 + slugBytes.length);
  input.set(domain, 0);
  input[domain.length] = 0;
  input.set(slugBytes, domain.length + 1);
  return hmacSha256Hex(conversationKey, input);
}

/** Derive NIP-AE `d` tag directly from a local secret key and peer pubkey. */
export function deriveEngramDTagFromKeys(
  mySecretKey: Uint8Array,
  peerPubkey: PubkeyInput,
  slug: string,
): Sha256Hex {
  const kC = nip44ConversationKey(mySecretKey, peerPubkey);
  return deriveEngramDTag(kC, slug);
}

/** Serialize an engram body to canonical compact JSON (`slug` first, no whitespace). */
export function serializeEngramBody(body: EngramBody): string {
  validateEngramSlug(body.slug);
  const json =
    body.kind === "core"
      ? `{"slug":${JSON.stringify(ENGRAM_CORE_SLUG)},"profile":${JSON.stringify(body.profile)}}`
      : `{"slug":${JSON.stringify(body.slug)},"value":${body.value === null ? "null" : JSON.stringify(body.value)}}`;
  const byteLen = utf8ToBytes(json).length;
  if (byteLen > ENGRAM_NIP44_PLAINTEXT_MAX) {
    throw new BuzzValidationError(
      `Engram body exceeds ${ENGRAM_NIP44_PLAINTEXT_MAX}-byte NIP-44 plaintext limit (got ${byteLen} bytes)`,
      { field: "value" },
    );
  }
  return json;
}

/**
 * Strict JSON parser that rejects duplicate object member names at any nesting depth
 * (required by NIP-AE Head Selection Rule 3).
 */
function parseStrictJsonNoDuplicateKeys(input: string): unknown {
  let pos = 0;
  const len = input.length;

  const skipWs = (): void => {
    while (pos < len) {
      const ch = input.charCodeAt(pos);
      if (ch === 32 || ch === 9 || ch === 10 || ch === 13) pos += 1;
      else break;
    }
  };

  const parseString = (): string => {
    const start = pos;
    pos += 1; // opening quote
    while (pos < len) {
      const ch = input.charCodeAt(pos);
      if (ch === 92 /* \ */) {
        pos += 2;
      } else if (ch === 34 /* " */) {
        pos += 1;
        return JSON.parse(input.slice(start, pos)) as string;
      } else {
        pos += 1;
      }
    }
    throw new BuzzValidationError("Unterminated JSON string in engram body");
  };

  const parseValue = (): unknown => {
    skipWs();
    if (pos >= len) throw new BuzzValidationError("Unexpected end of engram JSON");
    const ch = input.charAt(pos);
    if (ch === "{") {
      pos += 1;
      skipWs();
      const obj: Record<string, unknown> = {};
      const seen = new Set<string>();
      if (input.charAt(pos) === "}") {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        if (input.charAt(pos) !== '"') {
          throw new BuzzValidationError("Expected string key in engram JSON object");
        }
        const key = parseString();
        if (seen.has(key)) {
          throw new BuzzValidationError(
            `Duplicate JSON key in engram body: ${JSON.stringify(key)}`,
          );
        }
        seen.add(key);
        skipWs();
        if (input.charAt(pos) !== ":") {
          throw new BuzzValidationError("Expected ':' in engram JSON object");
        }
        pos += 1;
        obj[key] = parseValue();
        skipWs();
        const next = input.charAt(pos);
        if (next === ",") {
          pos += 1;
        } else if (next === "}") {
          pos += 1;
          return obj;
        } else {
          throw new BuzzValidationError("Expected ',' or '}' in engram JSON object");
        }
      }
    }
    if (ch === "[") {
      pos += 1;
      skipWs();
      const arr: unknown[] = [];
      if (input.charAt(pos) === "]") {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        const next = input.charAt(pos);
        if (next === ",") {
          pos += 1;
        } else if (next === "]") {
          pos += 1;
          return arr;
        } else {
          throw new BuzzValidationError("Expected ',' or ']' in engram JSON array");
        }
      }
    }
    if (ch === '"') return parseString();
    const rest = input.slice(pos);
    if (rest.startsWith("true")) {
      pos += 4;
      return true;
    }
    if (rest.startsWith("false")) {
      pos += 5;
      return false;
    }
    if (rest.startsWith("null")) {
      pos += 4;
      return null;
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest);
    if (numMatch) {
      pos += numMatch[0].length;
      return Number(numMatch[0]);
    }
    throw new BuzzValidationError("Invalid JSON token in engram body");
  };

  const result = parseValue();
  skipWs();
  if (pos !== len) {
    throw new BuzzValidationError("Trailing characters after engram JSON");
  }
  return result;
}

/** Parse and validate a decrypted NIP-AE engram body (rejecting duplicate JSON keys). */
export function parseEngramBody(json: string): EngramBody {
  const parsed = parseStrictJsonNoDuplicateKeys(json);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new BuzzValidationError("Engram body must be a JSON object");
  }
  const record = parsed as Record<string, unknown>;
  if (typeof record.slug !== "string") {
    throw new BuzzValidationError("Engram body missing string `slug`");
  }
  validateEngramSlug(record.slug);
  if (record.slug === ENGRAM_CORE_SLUG) {
    if (typeof record.profile !== "string") {
      throw new BuzzValidationError("Core engram missing string `profile`");
    }
    return { kind: "core", slug: "core", profile: record.profile };
  }
  if (record.value !== null && typeof record.value !== "string") {
    throw new BuzzValidationError("Memory engram `value` must be a string or null");
  }
  return { kind: "memory", slug: record.slug, value: record.value };
}

/** Build an encrypted NIP-AE `kind:30174` event using a pre-derived `dTag` and encrypted content. */
export function buildEngramEvent(dTag: Sha256Hex, encryptedContent: string): UnsignedEvent {
  return {
    kind: KIND.AGENT_ENGRAM,
    tags: [["d", dTag]],
    content: encryptedContent,
  };
}

/** Encrypt and build a NIP-AE `kind:30174` event directly from a conversation key. */
export function encryptEngramEvent(conversationKey: Uint8Array, body: EngramBody): UnsignedEvent {
  const dTag = deriveEngramDTag(conversationKey, body.slug);
  const plaintext = serializeEngramBody(body);
  const ciphertext = nip44Encrypt(plaintext, conversationKey);
  return buildEngramEvent(dTag, ciphertext);
}

/** Decrypt and parse a NIP-AE `kind:30174` event content using a conversation key. */
export function decryptEngramContent(conversationKey: Uint8Array, ciphertext: string): EngramBody {
  const plaintext = nip44Decrypt(ciphertext, conversationKey);
  return parseEngramBody(plaintext);
}
