import type { AuthTagTuple } from "../protocol/nip-oa.js";
import type {
  NostrEvent,
  PubkeyHex,
  PubkeyInput,
  Sha256Hex,
  UnsignedEvent,
} from "../protocol/types.js";

/** NIP-44 v2 encryption/decryption capability on a signer. */
export interface Nip44Cipher {
  encrypt(peerPubkey: PubkeyInput, plaintext: string): Promise<string>;
  decrypt(peerPubkey: PubkeyInput, ciphertext: string): Promise<string>;
}

/**
 * Runtime-neutral cryptographic signer interface.
 * Secret key custody stays outside the SDK (local key, NIP-07, NIP-46, KMS, or Buzz Desktop).
 */
export interface BuzzSigner {
  getPublicKey(): Promise<PubkeyHex>;
  signEvent(template: UnsignedEvent): Promise<NostrEvent>;
  readonly nip44?: Nip44Cipher;
  /** Optional key-isolating derivation for NIP-AE engram `d` tags (used by Buzz Desktop). */
  deriveEngramDTag?(peerPubkey: PubkeyInput, slug: string): Promise<Sha256Hex>;
}

/** Supplies short-lived NIP-FI bearer JWT assertions for enterprise relays. */
export interface FederatedIdentityProvider {
  getAssertion(
    relayUrl: string,
    options?: { readonly forceRefresh?: boolean; readonly signal?: AbortSignal },
  ): Promise<string | null>;
}

export type AuthTagInput = string | AuthTagTuple;

/** Normalized credentials bundle produced by credential resolvers such as `resolveLocalCredentials`. */
export interface ResolvedCredentials {
  readonly relay: string;
  readonly signer: BuzzSigner;
  readonly authTag?: AuthTagInput;
  readonly federatedIdentity?: FederatedIdentityProvider;
}
