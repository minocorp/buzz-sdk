import { chacha20 } from "@noble/ciphers/chacha";
import { schnorr, secp256k1 } from "@noble/curves/secp256k1";
import { expand as hkdfExpand, extract as hkdfExtract } from "@noble/hashes/hkdf";
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils";
import { base64, bech32 } from "@scure/base";
import { BuzzValidationError } from "../errors.js";
import type {
  ChannelId,
  EventIdHex,
  NostrEvent,
  PubkeyHex,
  Sha256Hex,
  UnsignedEvent,
} from "./types.js";

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export { bytesToHex, hexToBytes, randomBytes, utf8ToBytes };

/** Compute lowercase hex SHA-256 of UTF-8 string or raw bytes. */
export function sha256Hex(input: string | Uint8Array): Sha256Hex {
  const bytes = typeof input === "string" ? utf8ToBytes(input) : input;
  return bytesToHex(sha256(bytes)) as Sha256Hex;
}

/** Encode bytes to standard Base64. */
export function encodeBase64(bytes: Uint8Array): string {
  return base64.encode(bytes);
}

/** Decode standard Base64 to bytes. */
export function decodeBase64(input: string): Uint8Array {
  return base64.decode(input);
}

/** Check whether a 64-hex string is a valid x-only point on secp256k1. */
export function isValidSecp256k1XOnly(hex: string): boolean {
  if (!HEX_64_RE.test(hex)) return false;
  try {
    secp256k1.ProjectivePoint.fromHex(`02${hex.toLowerCase()}`);
    return true;
  } catch {
    return false;
  }
}

/** Validate and normalize a 64-char hex or `npub1...` public key to lowercase `PubkeyHex`. */
export function normalizePubkey(input: string, field: string = "pubkey"): PubkeyHex {
  const trimmed = input.trim();
  if (trimmed.startsWith("npub1")) {
    const decoded = decodeBech32Key(trimmed, "npub");
    return decoded as PubkeyHex;
  }
  if (!HEX_64_RE.test(trimmed)) {
    throw new BuzzValidationError(`${field} must be a 64-character hex pubkey or npub`, { field });
  }
  return trimmed.toLowerCase() as PubkeyHex;
}

/** Validate that a pubkey is 64-char hex AND lies on secp256k1 (required by strict broker contract). */
export function normalizeSecp256k1Pubkey(input: string, field: string = "pubkey"): PubkeyHex {
  const hex = normalizePubkey(input, field);
  if (!isValidSecp256k1XOnly(hex)) {
    throw new BuzzValidationError(`${field} is not a valid secp256k1 x-only public key`, {
      field,
    });
  }
  return hex;
}

/** Validate and normalize a 64-char hex or `note1...`/`nevent1...` event ID. */
export function normalizeEventId(input: string, field: string = "eventId"): EventIdHex {
  const trimmed = input.trim();
  if (trimmed.startsWith("note1")) {
    return decodeBech32Key(trimmed, "note") as EventIdHex;
  }
  if (trimmed.startsWith("nevent1")) {
    const tlv = decodeNevent(trimmed);
    return tlv.id;
  }
  if (!HEX_64_RE.test(trimmed)) {
    throw new BuzzValidationError(`${field} must be a 64-character hex event ID`, { field });
  }
  return trimmed.toLowerCase() as EventIdHex;
}

/** Validate and normalize a UUID channel/group ID to lowercase. */
export function normalizeChannelId(input: string, field: string = "channelId"): ChannelId {
  const trimmed = input.trim();
  if (!UUID_RE.test(trimmed)) {
    throw new BuzzValidationError(`${field} must be a valid UUID`, { field });
  }
  return trimmed.toLowerCase() as ChannelId;
}

/** Validate and normalize a 64-char hex SHA-256 digest to lowercase. */
export function normalizeSha256(input: string, field: string = "sha256"): Sha256Hex {
  const trimmed = input.trim();
  if (!HEX_64_RE.test(trimmed)) {
    throw new BuzzValidationError(`${field} must be a 64-character hex SHA-256`, { field });
  }
  return trimmed.toLowerCase() as Sha256Hex;
}

// ── NIP-19 Bech32 Helpers ────────────────────────────────────────────────────

function decodeBech32Key(value: string, expectedPrefix: "npub" | "nsec" | "note"): string {
  try {
    const { prefix, words } = bech32.decode(value as `${string}1${string}`, 1500);
    if (prefix !== expectedPrefix) {
      throw new BuzzValidationError(`Expected bech32 prefix "${expectedPrefix}", got "${prefix}"`);
    }
    const bytes = bech32.fromWords(words);
    if (bytes.length !== 32) {
      throw new BuzzValidationError(`Invalid ${expectedPrefix} payload length: ${bytes.length}`);
    }
    return bytesToHex(bytes);
  } catch (err) {
    if (err instanceof BuzzValidationError) throw err;
    throw new BuzzValidationError(`Invalid ${expectedPrefix} bech32 string`, { cause: err });
  }
}

export function encodeNpub(pubkeyHex: string): string {
  const hex = normalizePubkey(pubkeyHex);
  return bech32.encode("npub", bech32.toWords(hexToBytes(hex)), 1500);
}

export function encodeNsec(secretKeyHex: string): string {
  if (!HEX_64_RE.test(secretKeyHex)) {
    throw new BuzzValidationError("secret key must be 64 hex characters", { field: "secretKey" });
  }
  return bech32.encode("nsec", bech32.toWords(hexToBytes(secretKeyHex.toLowerCase())), 1500);
}

export function decodeNsec(nsec: string): Uint8Array {
  const hex = decodeBech32Key(nsec.trim(), "nsec");
  return hexToBytes(hex);
}

export function encodeNote(eventIdHex: string): string {
  const hex = normalizeEventId(eventIdHex);
  return bech32.encode("note", bech32.toWords(hexToBytes(hex)), 1500);
}

export interface DecodedNevent {
  readonly id: EventIdHex;
  readonly relays: readonly string[];
  readonly author?: PubkeyHex;
  readonly kind?: number;
}

export function decodeNevent(value: string): DecodedNevent {
  try {
    const { prefix, words } = bech32.decode(value as `${string}1${string}`, 5000);
    if (prefix !== "nevent") {
      throw new BuzzValidationError(`Expected bech32 prefix "nevent", got "${prefix}"`);
    }
    const bytes = bech32.fromWords(words);
    let id: EventIdHex | undefined;
    const relays: string[] = [];
    let author: PubkeyHex | undefined;
    let kind: number | undefined;
    let offset = 0;
    while (offset < bytes.length) {
      const t = bytes[offset];
      const l = bytes[offset + 1];
      if (t === undefined || l === undefined || offset + 2 + l > bytes.length) {
        throw new BuzzValidationError("Malformed NIP-19 TLV payload");
      }
      const slice = bytes.slice(offset + 2, offset + 2 + l);
      offset += 2 + l;
      if (t === 0 && l === 32) {
        id = bytesToHex(slice) as EventIdHex;
      } else if (t === 1) {
        relays.push(textDecoder.decode(slice));
      } else if (t === 2 && l === 32) {
        author = bytesToHex(slice) as PubkeyHex;
      } else if (t === 3 && l === 4) {
        const view = new DataView(slice.buffer, slice.byteOffset, 4);
        kind = view.getUint32(0, false);
      }
    }
    if (!id) {
      throw new BuzzValidationError("nevent missing required event ID TLV (type 0)");
    }
    return {
      id,
      relays,
      ...(author !== undefined ? { author } : {}),
      ...(kind !== undefined ? { kind } : {}),
    };
  } catch (err) {
    if (err instanceof BuzzValidationError) throw err;
    throw new BuzzValidationError("Invalid nevent bech32 string", { cause: err });
  }
}

export interface DecodedNprofile {
  readonly pubkey: PubkeyHex;
  readonly relays: readonly string[];
}

export function decodeNprofile(value: string): DecodedNprofile {
  try {
    const { prefix, words } = bech32.decode(value as `${string}1${string}`, 5000);
    if (prefix !== "nprofile") {
      throw new BuzzValidationError(`Expected bech32 prefix "nprofile", got "${prefix}"`);
    }
    const bytes = bech32.fromWords(words);
    let pubkey: PubkeyHex | undefined;
    const relays: string[] = [];
    let offset = 0;
    while (offset < bytes.length) {
      const t = bytes[offset];
      const l = bytes[offset + 1];
      if (t === undefined || l === undefined || offset + 2 + l > bytes.length) {
        throw new BuzzValidationError("Malformed nprofile TLV payload");
      }
      const slice = bytes.slice(offset + 2, offset + 2 + l);
      offset += 2 + l;
      if (t === 0 && l === 32) {
        pubkey = bytesToHex(slice) as PubkeyHex;
      } else if (t === 1) {
        relays.push(textDecoder.decode(slice));
      }
    }
    if (!pubkey) {
      throw new BuzzValidationError("nprofile missing required pubkey TLV (type 0)");
    }
    return { pubkey, relays };
  } catch (err) {
    if (err instanceof BuzzValidationError) throw err;
    throw new BuzzValidationError("Invalid nprofile bech32 string", { cause: err });
  }
}

// ── NIP-01 Event Hashing, Signing & Verification ─────────────────────────────

export function generateSecretKey(): Uint8Array {
  return schnorr.utils.randomPrivateKey();
}

export function getPublicKey(secretKey: Uint8Array): PubkeyHex {
  return bytesToHex(schnorr.getPublicKey(secretKey)) as PubkeyHex;
}

export function serializeEventForId(
  event: Pick<NostrEvent, "pubkey" | "created_at" | "kind" | "tags" | "content">,
): string {
  return JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]);
}

export function computeEventId(
  event: Pick<NostrEvent, "pubkey" | "created_at" | "kind" | "tags" | "content">,
): EventIdHex {
  return bytesToHex(sha256(utf8ToBytes(serializeEventForId(event)))) as EventIdHex;
}

export function signEventWithSecretKey(
  template: UnsignedEvent,
  secretKey: Uint8Array,
  nowSec: number = Math.floor(Date.now() / 1000),
): NostrEvent {
  const pubkey = getPublicKey(secretKey);
  const created_at = template.created_at ?? nowSec;
  const tags = template.tags.map((t) => [...t]);
  const id = computeEventId({
    pubkey,
    created_at,
    kind: template.kind,
    tags,
    content: template.content,
  });
  const sig = bytesToHex(schnorr.sign(id, secretKey));
  return {
    id,
    pubkey,
    created_at,
    kind: template.kind,
    tags,
    content: template.content,
    sig,
  };
}

export function verifyEventSignature(event: NostrEvent): boolean {
  if (!HEX_64_RE.test(event.id) || !HEX_64_RE.test(event.pubkey)) return false;
  if (event.sig.length !== 128) return false;
  try {
    const expectedId = computeEventId(event);
    if (expectedId !== event.id.toLowerCase()) return false;
    return schnorr.verify(event.sig, expectedId, event.pubkey);
  } catch {
    return false;
  }
}

/** Sign a 32-byte digest with BIP-340 Schnorr (used by NIP-OA). */
export function signSchnorrDigest(digest32: Uint8Array, secretKey: Uint8Array): string {
  return bytesToHex(schnorr.sign(digest32, secretKey));
}

/** Verify a BIP-340 Schnorr signature over a 32-byte digest (used by NIP-OA). */
export function verifySchnorrDigest(
  signatureHex: string,
  digest32: Uint8Array,
  pubkeyHex: string,
): boolean {
  try {
    return schnorr.verify(signatureHex, digest32, pubkeyHex);
  } catch {
    return false;
  }
}

// ── NIP-44 v2 Encryption / Decryption ────────────────────────────────────────

const NIP44_SALT = utf8ToBytes("nip44-v2");
const NIP44_MIN_PLAINTEXT = 1;
const NIP44_MAX_PLAINTEXT = 65_535;

/** Derive the 32-byte symmetric NIP-44 v2 conversation key between `secretKey` and `peerPubkeyHex`. */
export function nip44ConversationKey(secretKey: Uint8Array, peerPubkeyHex: string): Uint8Array {
  const peer = normalizePubkey(peerPubkeyHex, "peerPubkey");
  const sharedPoint = secp256k1.getSharedSecret(secretKey, `02${peer}`);
  const sharedX = sharedPoint.subarray(1, 33);
  return hkdfExtract(sha256, sharedX, NIP44_SALT);
}

export function nip44CalcPaddedLen(unpaddedLen: number): number {
  if (unpaddedLen < NIP44_MIN_PLAINTEXT || unpaddedLen > NIP44_MAX_PLAINTEXT) {
    throw new BuzzValidationError(
      `NIP-44 plaintext length must be 1..=${NIP44_MAX_PLAINTEXT} bytes (got ${unpaddedLen})`,
    );
  }
  if (unpaddedLen <= 32) return 32;
  const nextPower = 1 << (Math.floor(Math.log2(unpaddedLen - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((unpaddedLen - 1) / chunk) + 1);
}

function nip44MessageKeys(
  conversationKey: Uint8Array,
  nonce: Uint8Array,
): { chachaKey: Uint8Array; chachaNonce: Uint8Array; hmacKey: Uint8Array } {
  if (conversationKey.length !== 32) {
    throw new BuzzValidationError("NIP-44 conversation key must be 32 bytes");
  }
  if (nonce.length !== 32) {
    throw new BuzzValidationError("NIP-44 nonce must be 32 bytes");
  }
  const keys = hkdfExpand(sha256, conversationKey, nonce, 76);
  return {
    chachaKey: keys.subarray(0, 32),
    chachaNonce: keys.subarray(32, 44),
    hmacKey: keys.subarray(44, 76),
  };
}

function nip44Pad(plaintext: string): Uint8Array {
  const unpadded = utf8ToBytes(plaintext);
  const len = unpadded.length;
  const paddedLen = nip44CalcPaddedLen(len);
  const out = new Uint8Array(2 + paddedLen);
  out[0] = (len >> 8) & 0xff;
  out[1] = len & 0xff;
  out.set(unpadded, 2);
  return out;
}

function nip44Unpad(padded: Uint8Array): string {
  if (padded.length < 34) {
    throw new BuzzValidationError("NIP-44 padded payload too short");
  }
  const unpaddedLen = ((padded[0] ?? 0) << 8) | (padded[1] ?? 0);
  if (unpaddedLen < NIP44_MIN_PLAINTEXT || unpaddedLen > NIP44_MAX_PLAINTEXT) {
    throw new BuzzValidationError("Invalid NIP-44 unpadded length");
  }
  const expectedPaddedLen = nip44CalcPaddedLen(unpaddedLen);
  if (padded.length !== 2 + expectedPaddedLen) {
    throw new BuzzValidationError("Invalid NIP-44 padding length");
  }
  return textDecoder.decode(padded.subarray(2, 2 + unpaddedLen));
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

function concatBytes(...arrays: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

/** Encrypt UTF-8 plaintext using NIP-44 v2 with a derived conversation key. */
export function nip44Encrypt(
  plaintext: string,
  conversationKey: Uint8Array,
  nonce: Uint8Array = randomBytes(32),
): string {
  const { chachaKey, chachaNonce, hmacKey } = nip44MessageKeys(conversationKey, nonce);
  const padded = nip44Pad(plaintext);
  const ciphertext = chacha20(chachaKey, chachaNonce, padded);
  const mac = hmac(sha256, hmacKey, concatBytes(nonce, ciphertext));
  return base64.encode(concatBytes(new Uint8Array([2]), nonce, ciphertext, mac));
}

/** Decrypt a NIP-44 v2 payload using a derived conversation key. */
export function nip44Decrypt(payload: string, conversationKey: Uint8Array): string {
  if (payload.length === 0 || payload.startsWith("#")) {
    throw new BuzzValidationError("Unsupported NIP-44 payload version");
  }
  if (payload.length < 132 || payload.length > 87_472) {
    throw new BuzzValidationError(`Invalid NIP-44 payload length: ${payload.length}`);
  }
  let data: Uint8Array;
  try {
    data = base64.decode(payload);
  } catch (err) {
    throw new BuzzValidationError("Invalid base64 in NIP-44 payload", { cause: err });
  }
  if (data.length < 99 || data.length > 65_603) {
    throw new BuzzValidationError(`Invalid decoded NIP-44 length: ${data.length}`);
  }
  if (data[0] !== 2) {
    throw new BuzzValidationError(`Unsupported NIP-44 version: ${data[0]}`);
  }
  const nonce = data.subarray(1, 33);
  const ciphertext = data.subarray(33, data.length - 32);
  const mac = data.subarray(data.length - 32);
  const { chachaKey, chachaNonce, hmacKey } = nip44MessageKeys(conversationKey, nonce);
  const expectedMac = hmac(sha256, hmacKey, concatBytes(nonce, ciphertext));
  if (!constantTimeEqual(mac, expectedMac)) {
    throw new BuzzValidationError("Invalid NIP-44 MAC");
  }
  const padded = chacha20(chachaKey, chachaNonce, ciphertext);
  return nip44Unpad(padded);
}

/** Quick structural heuristic matching `buzz-core::observer::content_looks_like_nip44`. */
export function contentLooksLikeNip44(content: string): boolean {
  if (content.length < 132 || content.length > 87_472 || content.startsWith("#")) {
    return false;
  }
  try {
    const raw = base64.decode(content);
    return raw.length >= 99 && raw.length <= 65_603 && raw[0] === 2;
  } catch {
    return false;
  }
}

/** Compute HMAC-SHA256 returning lowercase hex. */
export function hmacSha256Hex(key: Uint8Array, data: Uint8Array): Sha256Hex {
  return bytesToHex(hmac(sha256, key, data)) as Sha256Hex;
}

/** Generate a RFC 4122 v4 UUID using Web Crypto. */
export function randomUuid(): ChannelId {
  return crypto.randomUUID().toLowerCase() as ChannelId;
}
