import { BuzzAuthError, BuzzTransportError } from "../errors.js";
import { buildNip98AuthEvent } from "../protocol/builders/domain.js";
import { encodeBase64, normalizePubkey, sha256Hex, utf8ToBytes } from "../protocol/crypto.js";
import type { NostrEvent, PubkeyHex, PubkeyInput, UnsignedEvent } from "../protocol/types.js";
import type { BuzzSigner, FederatedIdentityProvider, Nip44Cipher } from "./types.js";

/** Structural shape of a browser NIP-07 `window.nostr` provider. */
export interface Nip07WindowProvider {
  getPublicKey(): Promise<string>;
  signEvent(event: {
    kind: number;
    created_at: number;
    tags: string[][];
    content: string;
  }): Promise<NostrEvent>;
  readonly nip44?: {
    encrypt(pubkey: string, plaintext: string): Promise<string>;
    decrypt(pubkey: string, ciphertext: string): Promise<string>;
  };
}

/** Create a `BuzzSigner` backed by a browser NIP-07 extension (`window.nostr`). */
export function createNip07Signer(
  provider?: Nip07WindowProvider,
  options?: { readonly now?: () => number },
): BuzzSigner {
  const now = options?.now ?? (() => Math.floor(Date.now() / 1000));
  const resolveProvider = (): Nip07WindowProvider => {
    const p = provider ?? (globalThis as unknown as { nostr?: Nip07WindowProvider }).nostr;
    if (!p) {
      throw new BuzzAuthError("NIP-07 provider (window.nostr) is not available");
    }
    return p;
  };

  const nip44: Nip44Cipher = {
    async encrypt(peerPubkey: PubkeyInput, plaintext: string): Promise<string> {
      const p = resolveProvider();
      if (!p.nip44) {
        throw new BuzzAuthError("NIP-07 provider does not implement nip44.encrypt");
      }
      return p.nip44.encrypt(normalizePubkey(peerPubkey, "peerPubkey"), plaintext);
    },
    async decrypt(peerPubkey: PubkeyInput, ciphertext: string): Promise<string> {
      const p = resolveProvider();
      if (!p.nip44) {
        throw new BuzzAuthError("NIP-07 provider does not implement nip44.decrypt");
      }
      return p.nip44.decrypt(normalizePubkey(peerPubkey, "peerPubkey"), ciphertext);
    },
  };

  return {
    async getPublicKey(): Promise<PubkeyHex> {
      return normalizePubkey(await resolveProvider().getPublicKey());
    },
    async signEvent(template: UnsignedEvent): Promise<NostrEvent> {
      return resolveProvider().signEvent({
        kind: template.kind,
        created_at: template.created_at ?? now(),
        tags: template.tags.map((t) => [...t]),
        content: template.content,
      });
    },
    nip44,
  };
}

/** Structural shape accepted from `nostr-tools` or compatible third-party signer objects. */
export interface NostrToolsLikeSigner {
  getPublicKey(): string | Promise<string>;
  signEvent(event: {
    kind: number;
    created_at: number;
    tags: string[][];
    content: string;
  }): NostrEvent | Promise<NostrEvent>;
  readonly nip44?: {
    encrypt(pubkey: string, plaintext: string): string | Promise<string>;
    decrypt(pubkey: string, ciphertext: string): string | Promise<string>;
  };
}

/** Zero-dependency structural adapter for `nostr-tools` / NDK signers. */
export function fromNostrToolsSigner(
  signer: NostrToolsLikeSigner,
  options?: { readonly now?: () => number },
): BuzzSigner {
  const now = options?.now ?? (() => Math.floor(Date.now() / 1000));
  const signerNip44 = signer.nip44;
  const nip44: Nip44Cipher | undefined =
    signerNip44 !== undefined
      ? {
          encrypt: async (peerPubkey: PubkeyInput, plaintext: string): Promise<string> =>
            Promise.resolve(
              signerNip44.encrypt(normalizePubkey(peerPubkey, "peerPubkey"), plaintext),
            ),
          decrypt: async (peerPubkey: PubkeyInput, ciphertext: string): Promise<string> =>
            Promise.resolve(
              signerNip44.decrypt(normalizePubkey(peerPubkey, "peerPubkey"), ciphertext),
            ),
        }
      : undefined;

  return {
    async getPublicKey(): Promise<PubkeyHex> {
      return normalizePubkey(await Promise.resolve(signer.getPublicKey()));
    },
    async signEvent(template: UnsignedEvent): Promise<NostrEvent> {
      return Promise.resolve(
        signer.signEvent({
          kind: template.kind,
          created_at: template.created_at ?? now(),
          tags: template.tags.map((t) => [...t]),
          content: template.content,
        }),
      );
    },
    ...(nip44 !== undefined ? { nip44 } : {}),
  };
}

export interface NipFaProviderOptions {
  /** NIP-FA adapter base URL (e.g. `https://identity.example.org`). */
  readonly adapterUrl: string;
  /** Human NIP-FA sign-in session token. */
  readonly sessionToken: string;
  /** Signer proving control of the Nostr key being bound. */
  readonly signer: BuzzSigner;
  readonly fetch?: typeof globalThis.fetch;
  readonly now?: () => number;
  /** Refresh assertion this many seconds before JWT `exp` (default 30s). */
  readonly refreshMarginSeconds?: number;
}

function parseJwtExpiry(jwt: string): number | undefined {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[1]) return undefined;
  try {
    const padded = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (padded.length % 4)) % 4;
    const json = new TextDecoder().decode(
      Uint8Array.from(atob(`${padded}${"=".repeat(padLen)}`), (c) => c.charCodeAt(0)),
    );
    const payload = JSON.parse(json) as { exp?: unknown };
    return typeof payload.exp === "number" ? payload.exp : undefined;
  } catch {
    return undefined;
  }
}

/**
 * NIP-FA Federated Identity Adapter client.
 * Requests short-lived NIP-FI JWT assertions via NIP-98 proof and caches them in memory
 * until shortly before expiry (never writes assertions to disk).
 */
export function createNipFaProvider(options: NipFaProviderOptions): FederatedIdentityProvider {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const margin = options.refreshMarginSeconds ?? 30;
  const base = options.adapterUrl.replace(/\/+$/, "");
  const cache = new Map<string, { readonly token: string; readonly expiresAt: number }>();

  return {
    async getAssertion(
      relayUrl: string,
      callOpts?: { readonly forceRefresh?: boolean; readonly signal?: AbortSignal },
    ): Promise<string | null> {
      const current = now();
      if (!callOpts?.forceRefresh) {
        const cached = cache.get(relayUrl);
        if (cached !== undefined && cached.expiresAt - margin > current) {
          return cached.token;
        }
      }

      const url = `${base}/v1/assertions`;
      const body = JSON.stringify({ audience: relayUrl });
      const nip98Event = await options.signer.signEvent(
        buildNip98AuthEvent({
          url,
          method: "POST",
          payloadSha256: sha256Hex(body),
          createdAt: current,
        }),
      );
      const nostrHeader = `Nostr ${encodeBase64(utf8ToBytes(JSON.stringify(nip98Event)))}`;

      const res = await fetchFn(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: nostrHeader,
          "X-Session-Token": options.sessionToken,
        },
        body,
        ...(callOpts?.signal !== undefined ? { signal: callOpts.signal } : {}),
      });
      const text = await res.text();
      if (res.status === 401 || res.status === 403) {
        cache.delete(relayUrl);
        throw new BuzzAuthError(`NIP-FA adapter rejected session (${res.status}): ${text}`, {
          status: res.status,
        });
      }
      if (!res.ok) {
        throw new BuzzTransportError(`NIP-FA adapter HTTP ${res.status}: ${text}`, {
          status: res.status,
        });
      }
      const parsed = JSON.parse(text) as { assertion?: unknown; expires_at?: unknown };
      if (typeof parsed.assertion !== "string" || parsed.assertion.length === 0) {
        throw new BuzzAuthError("NIP-FA adapter returned empty assertion");
      }
      const exp =
        typeof parsed.expires_at === "number"
          ? parsed.expires_at
          : (parseJwtExpiry(parsed.assertion) ?? current + 300);
      cache.set(relayUrl, { token: parsed.assertion, expiresAt: exp });
      return parsed.assertion;
    },
  };
}
