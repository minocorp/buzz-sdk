import { sha256 } from "@noble/hashes/sha256";
import { utf8ToBytes } from "@noble/hashes/utils";
import { BuzzValidationError } from "../errors.js";
import { getPublicKey, normalizePubkey, signSchnorrDigest, verifySchnorrDigest } from "./crypto.js";
import type { PubkeyHex, PubkeyInput } from "./types.js";

export type AuthTagTuple = readonly ["auth", PubkeyHex, string, string];

export interface ParsedAuthTag {
  readonly ownerPubkey: PubkeyHex;
  readonly conditions: string;
  readonly signature: string;
  readonly tag: AuthTagTuple;
  readonly json: string;
}

const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const LOWER_HEX_128_RE = /^[0-9a-f]{128}$/;

function validateCanonicalDecimal(value: string, min: number, max: number, label: string): void {
  if (value.length === 0) {
    throw new BuzzValidationError(`${label} value must not be empty`, { field: "conditions" });
  }
  if (value.length > 1 && value.startsWith("0")) {
    throw new BuzzValidationError(`${label} value has leading zero: ${JSON.stringify(value)}`, {
      field: "conditions",
    });
  }
  if (!/^[0-9]+$/.test(value)) {
    throw new BuzzValidationError(`${label} value is not a valid decimal`, { field: "conditions" });
  }
  const num = Number(value);
  if (!Number.isSafeInteger(num) || num < min || num > max) {
    throw new BuzzValidationError(`${label} value ${value} out of range [${min}, ${max}]`, {
      field: "conditions",
    });
  }
}

/** Validate NIP-OA conditions grammar (`""`, or `&`-joined `kind=`, `created_at<`, `created_at>`). */
export function validateNipOaConditions(conditions: string): void {
  if (conditions.length === 0) return;
  if (/\s/.test(conditions)) {
    throw new BuzzValidationError("NIP-OA conditions must not contain whitespace", {
      field: "conditions",
    });
  }
  for (const clause of conditions.split("&")) {
    if (clause.length === 0) {
      throw new BuzzValidationError("Empty clause in NIP-OA conditions", { field: "conditions" });
    }
    if (clause.startsWith("kind=")) {
      validateCanonicalDecimal(clause.slice(5), 0, 65_535, "kind");
    } else if (clause.startsWith("created_at<")) {
      validateCanonicalDecimal(clause.slice(11), 0, 4_294_967_295, "created_at<");
    } else if (clause.startsWith("created_at>")) {
      validateCanonicalDecimal(clause.slice(11), 0, 4_294_967_295, "created_at>");
    } else {
      throw new BuzzValidationError(`Unsupported NIP-OA clause: ${JSON.stringify(clause)}`, {
        field: "conditions",
      });
    }
  }
}

/** Build the NIP-OA signing preimage: `nostr:agent-auth:<agent_pubkey_hex>:<conditions>`. */
export function buildNipOaPreimage(agentPubkey: PubkeyInput, conditions: string): string {
  const agent = normalizePubkey(agentPubkey, "agentPubkey");
  return `nostr:agent-auth:${agent}:${conditions}`;
}

/**
 * Compute a NIP-OA `auth` tag authorizing `agentPubkey` under `conditions`, signed with `ownerSecretKey`.
 * Rejects self-attestation (`ownerPubkey === agentPubkey`).
 */
export function computeNipOaAuthTag(
  ownerSecretKey: Uint8Array,
  agentPubkey: PubkeyInput,
  conditions: string = "",
): ParsedAuthTag {
  const ownerPubkey = getPublicKey(ownerSecretKey);
  const agent = normalizePubkey(agentPubkey, "agentPubkey");
  if (ownerPubkey === agent) {
    throw new BuzzValidationError(
      "owner and agent pubkeys must differ (self-attestation rejected)",
    );
  }
  validateNipOaConditions(conditions);
  const preimage = buildNipOaPreimage(agent, conditions);
  const digest = sha256(utf8ToBytes(preimage));
  const signature = signSchnorrDigest(digest, ownerSecretKey);
  const tag: AuthTagTuple = ["auth", ownerPubkey, conditions, signature];
  return {
    ownerPubkey,
    conditions,
    signature,
    tag,
    json: JSON.stringify(tag),
  };
}

/**
 * Parse and structurally validate a NIP-OA `auth` tag from JSON string or tuple.
 * Also normalizes unquoted CLI shorthand `[auth,hex,,sig]` when `allowShorthand` is true.
 */
export function parseNipOaAuthTag(
  input: string | readonly string[],
  options?: { readonly allowShorthand?: boolean },
): ParsedAuthTag {
  let parts: readonly unknown[];
  if (typeof input === "string") {
    const trimmed = input.trim();
    const jsonInput =
      options?.allowShorthand && trimmed.startsWith("[auth,") && !trimmed.includes('"')
        ? JSON.stringify(trimmed.slice(1, -1).split(","))
        : trimmed;
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonInput);
    } catch (err) {
      throw new BuzzValidationError("NIP-OA auth tag must be a valid JSON array", {
        field: "authTag",
        cause: err,
      });
    }
    if (!Array.isArray(parsed)) {
      throw new BuzzValidationError("NIP-OA auth tag must be a JSON array", { field: "authTag" });
    }
    parts = parsed;
  } else {
    parts = input;
  }

  if (parts.length !== 4) {
    throw new BuzzValidationError(`NIP-OA auth tag must have 4 elements (got ${parts.length})`, {
      field: "authTag",
    });
  }
  const [tagName, ownerHex, conditions, sigHex] = parts;
  if (
    tagName !== "auth" ||
    typeof ownerHex !== "string" ||
    typeof conditions !== "string" ||
    typeof sigHex !== "string"
  ) {
    throw new BuzzValidationError('NIP-OA auth tag elements must be strings starting with "auth"', {
      field: "authTag",
    });
  }
  if (!LOWER_HEX_64_RE.test(ownerHex)) {
    throw new BuzzValidationError("NIP-OA owner pubkey must be 64 lowercase hex characters", {
      field: "authTag",
    });
  }
  if (!LOWER_HEX_128_RE.test(sigHex)) {
    throw new BuzzValidationError("NIP-OA signature must be 128 lowercase hex characters", {
      field: "authTag",
    });
  }
  validateNipOaConditions(conditions);

  const tag: AuthTagTuple = ["auth", ownerHex as PubkeyHex, conditions, sigHex];
  return {
    ownerPubkey: ownerHex as PubkeyHex,
    conditions,
    signature: sigHex,
    tag,
    json: JSON.stringify(tag),
  };
}

/** Verify a NIP-OA `auth` tag cryptographically for `agentPubkey` and optional event constraints. */
export function verifyNipOaAuthTag(
  input: string | readonly string[],
  agentPubkey: PubkeyInput,
  context?: { readonly kind?: number; readonly createdAt?: number },
): ParsedAuthTag {
  const parsed = parseNipOaAuthTag(input);
  const agent = normalizePubkey(agentPubkey, "agentPubkey");
  if (parsed.ownerPubkey === agent) {
    throw new BuzzValidationError("NIP-OA self-attestation is forbidden", { field: "authTag" });
  }
  const digest = sha256(utf8ToBytes(buildNipOaPreimage(agent, parsed.conditions)));
  if (!verifySchnorrDigest(parsed.signature, digest, parsed.ownerPubkey)) {
    throw new BuzzValidationError("NIP-OA Schnorr signature verification failed", {
      field: "authTag",
    });
  }

  if (parsed.conditions.length > 0 && context !== undefined) {
    for (const clause of parsed.conditions.split("&")) {
      if (clause.startsWith("kind=") && context.kind !== undefined) {
        const expected = Number(clause.slice(5));
        if (context.kind !== expected) {
          throw new BuzzValidationError(
            `NIP-OA kind condition failed: expected ${expected}, got ${context.kind}`,
            { field: "authTag" },
          );
        }
      } else if (clause.startsWith("created_at<") && context.createdAt !== undefined) {
        const bound = Number(clause.slice(11));
        if (!(context.createdAt < bound)) {
          throw new BuzzValidationError(
            `NIP-OA created_at<${bound} condition failed (got ${context.createdAt})`,
            { field: "authTag" },
          );
        }
      } else if (clause.startsWith("created_at>") && context.createdAt !== undefined) {
        const bound = Number(clause.slice(11));
        if (!(context.createdAt > bound)) {
          throw new BuzzValidationError(
            `NIP-OA created_at>${bound} condition failed (got ${context.createdAt})`,
            { field: "authTag" },
          );
        }
      }
    }
  }

  return parsed;
}
