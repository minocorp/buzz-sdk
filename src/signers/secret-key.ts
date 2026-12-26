import { BuzzAuthError, BuzzValidationError } from "../errors.js";
import {
  decodeNsec,
  generateSecretKey,
  getPublicKey,
  hexToBytes,
  nip44ConversationKey,
  nip44Decrypt,
  nip44Encrypt,
  signEventWithSecretKey,
} from "../protocol/crypto.js";
import { deriveEngramDTag } from "../protocol/nip-ae.js";
import type {
  NostrEvent,
  PubkeyHex,
  PubkeyInput,
  Sha256Hex,
  UnsignedEvent,
} from "../protocol/types.js";
import type { BuzzSigner, Nip44Cipher } from "./types.js";

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

/**
 * In-memory secp256k1 signer supporting hex, `nsec1...`, or raw 32-byte keys,
 * including full NIP-44 v2 and NIP-AE engram d-tag derivation.
 */
export class SecretKeySigner implements BuzzSigner {
  readonly #secretKey: Uint8Array;
  readonly #pubkey: PubkeyHex;
  readonly #now: () => number;
  #destroyed: boolean = false;

  readonly nip44: Nip44Cipher;

  constructor(secretKey: Uint8Array, options?: { readonly now?: () => number }) {
    if (secretKey.length !== 32) {
      throw new BuzzValidationError(`secretKey must be 32 bytes (got ${secretKey.length})`, {
        field: "secretKey",
      });
    }
    this.#secretKey = new Uint8Array(secretKey);
    this.#pubkey = getPublicKey(this.#secretKey);
    this.#now = options?.now ?? (() => Math.floor(Date.now() / 1000));
    this.nip44 = {
      encrypt: async (peerPubkey: PubkeyInput, plaintext: string): Promise<string> => {
        const key = nip44ConversationKey(this.#requireKey(), peerPubkey);
        return nip44Encrypt(plaintext, key);
      },
      decrypt: async (peerPubkey: PubkeyInput, ciphertext: string): Promise<string> => {
        const key = nip44ConversationKey(this.#requireKey(), peerPubkey);
        return nip44Decrypt(ciphertext, key);
      },
    };
  }

  /** Parse a 64-char hex secret key or `nsec1...` bech32 secret key. */
  static fromSecret(secret: string, options?: { readonly now?: () => number }): SecretKeySigner {
    const trimmed = secret.trim();
    if (trimmed.startsWith("nsec1")) {
      return new SecretKeySigner(decodeNsec(trimmed), options);
    }
    if (HEX_64_RE.test(trimmed)) {
      return new SecretKeySigner(hexToBytes(trimmed.toLowerCase()), options);
    }
    throw new BuzzValidationError("secret must be a 64-character hex string or nsec1... key", {
      field: "secret",
    });
  }

  /** Generate a fresh random ephemeral keypair signer. */
  static generate(options?: { readonly now?: () => number }): SecretKeySigner {
    return new SecretKeySigner(generateSecretKey(), options);
  }

  #requireKey(): Uint8Array {
    if (this.#destroyed) {
      throw new BuzzAuthError("SecretKeySigner has been destroyed");
    }
    return this.#secretKey;
  }

  async getPublicKey(): Promise<PubkeyHex> {
    this.#requireKey();
    return this.#pubkey;
  }

  async signEvent(template: UnsignedEvent): Promise<NostrEvent> {
    return signEventWithSecretKey(template, this.#requireKey(), this.#now());
  }

  async deriveEngramDTag(peerPubkey: PubkeyInput, slug: string): Promise<Sha256Hex> {
    const kC = nip44ConversationKey(this.#requireKey(), peerPubkey);
    return deriveEngramDTag(kC, slug);
  }

  /** Zeroize the in-memory secret key bytes. Further signing calls will throw. */
  destroy(): void {
    this.#secretKey.fill(0);
    this.#destroyed = true;
  }
}
