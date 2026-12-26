import { BuzzAuthError, BuzzConflictError, BuzzValidationError } from "../errors.js";
import { normalizePubkey, sha256Hex } from "../protocol/crypto.js";
import { KIND } from "../protocol/kinds.js";
import {
  buildEngramEvent,
  ENGRAM_CORE_SLUG,
  type EngramBody,
  normalizeEngramSlug,
  parseEngramBody,
  serializeEngramBody,
} from "../protocol/nip-ae.js";
import type {
  EngramEntry,
  PubkeyHex,
  PubkeyInput,
  PublishReceipt,
  Sha256Hex,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface MemoryScopeOptions {
  /** Peer pubkey (owner pubkey when called by an agent; agent pubkey when called by an owner). */
  readonly peerPubkey?: PubkeyInput;
  /** Author pubkey whose engrams to read (defaults to caller's own pubkey). */
  readonly authorPubkey?: PubkeyInput;
  readonly signal?: AbortSignal;
}

export interface MemoryActions {
  list(options?: MemoryScopeOptions & { readonly limit?: number }): Promise<EngramEntry[]>;
  get(slug: string, options?: MemoryScopeOptions): Promise<EngramEntry | null>;
  hash(slug: string, options?: MemoryScopeOptions): Promise<Sha256Hex | null>;
  set(slug: string, value: string, options?: MemoryScopeOptions): Promise<PublishReceipt>;
  /** Optimistic CAS update: reads current entry, runs `transform`, and rejects on concurrent drift. */
  update(
    slug: string,
    options: MemoryScopeOptions & {
      readonly transform: (current: string | null) => string;
      readonly maxAttempts?: number;
    },
  ): Promise<{
    readonly value: string;
    readonly sha256: Sha256Hex;
    readonly receipt: PublishReceipt;
  }>;
  /** Publish a tombstone for `slug` (forbidden on `"core"` — use `set("core", "")`). */
  remove(slug: string, options?: MemoryScopeOptions): Promise<PublishReceipt>;
}

export function createMemoryActions(transport: BuzzTransport): MemoryActions {
  const resolvePeer = async (peerInput?: PubkeyInput): Promise<PubkeyHex> => {
    if (peerInput !== undefined) return normalizePubkey(peerInput, "peerPubkey");
    if (transport.authTag !== undefined) return transport.authTag.ownerPubkey;
    return transport.getPublicKey();
  };

  const requireNip44 = () => {
    if (!transport.signer.nip44) {
      throw new BuzzAuthError("Configured signer does not support NIP-44 for NIP-AE memory");
    }
    return transport.signer.nip44;
  };

  const deriveDTag = async (peer: PubkeyHex, slug: string): Promise<Sha256Hex> => {
    if (!transport.signer.deriveEngramDTag) {
      throw new BuzzAuthError("Configured signer does not support NIP-AE deriveEngramDTag");
    }
    return transport.signer.deriveEngramDTag(peer, slug);
  };

  const decodeEvent = async (
    peer: PubkeyHex,
    ev: {
      id: EngramEntry["eventId"];
      created_at: number;
      content: string;
      raw: EngramEntry["raw"];
    },
  ): Promise<EngramEntry | null> => {
    const nip44 = requireNip44();
    const plaintext = await nip44.decrypt(peer, ev.content);
    const body = parseEngramBody(plaintext);
    let value: string;
    if (body.kind === "core") {
      value = body.profile;
    } else {
      if (body.value === null) return null; // tombstone
      value = body.value;
    }
    return {
      slug: body.slug,
      value,
      sha256: sha256Hex(value),
      createdAt: ev.created_at,
      eventId: ev.id,
      raw: ev.raw,
    };
  };

  return {
    async list(options): Promise<EngramEntry[]> {
      const peer = await resolvePeer(options?.peerPubkey);
      const author =
        options?.authorPubkey !== undefined
          ? normalizePubkey(options.authorPubkey, "authorPubkey")
          : await transport.getPublicKey();
      const events = await transport.query(
        { kinds: [KIND.AGENT_ENGRAM], authors: [author], limit: options?.limit ?? 500 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const entries: EngramEntry[] = [];
      for (const ev of events) {
        try {
          const decoded = await decodeEvent(peer, {
            id: ev.id,
            created_at: ev.created_at,
            content: ev.content,
            raw: ev,
          });
          if (decoded !== null) entries.push(decoded);
        } catch {
          // Ignore unreadable / foreign-key engrams
        }
      }
      return entries.sort((a, b) => a.slug.localeCompare(b.slug));
    },

    async get(rawSlug, options): Promise<EngramEntry | null> {
      const slug = normalizeEngramSlug(rawSlug);
      const peer = await resolvePeer(options?.peerPubkey);
      const dTag = await deriveDTag(peer, slug);
      const author =
        options?.authorPubkey !== undefined
          ? normalizePubkey(options.authorPubkey, "authorPubkey")
          : await transport.getPublicKey();
      const events = await transport.query(
        { kinds: [KIND.AGENT_ENGRAM], authors: [author], "#d": [dTag], limit: 5 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const head = events
        .slice()
        .sort((a, b) => b.created_at - a.created_at || a.id.localeCompare(b.id))[0];
      if (!head) return null;
      return decodeEvent(peer, {
        id: head.id,
        created_at: head.created_at,
        content: head.content,
        raw: head,
      });
    },

    async hash(rawSlug, options): Promise<Sha256Hex | null> {
      const entry = await this.get(rawSlug, options);
      return entry?.sha256 ?? null;
    },

    async set(rawSlug, value, options): Promise<PublishReceipt> {
      const slug = normalizeEngramSlug(rawSlug);
      const peer = await resolvePeer(options?.peerPubkey);
      const nip44 = requireNip44();
      const dTag = await deriveDTag(peer, slug);
      const body: EngramBody =
        slug === ENGRAM_CORE_SLUG
          ? { kind: "core", slug: "core", profile: value }
          : { kind: "memory", slug, value };
      const plaintext = serializeEngramBody(body);
      const ciphertext = await nip44.encrypt(peer, plaintext);
      return transport.publishReceipt(
        buildEngramEvent(dTag, ciphertext),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async update(rawSlug, options) {
      const maxAttempts = options.maxAttempts ?? 3;
      const slug = normalizeEngramSlug(rawSlug);
      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        const before = await this.get(slug, options);
        const nextValue = options.transform(before?.value ?? null);
        const receipt = await this.set(slug, nextValue, options);
        const after = await this.get(slug, options);
        const expectedHash = sha256Hex(nextValue);
        if (after !== null && after.sha256 === expectedHash) {
          return { value: nextValue, sha256: expectedHash, receipt };
        }
      }
      throw new BuzzConflictError(`Concurrent write conflict updating engram "${slug}"`);
    },

    async remove(rawSlug, options): Promise<PublishReceipt> {
      const slug = normalizeEngramSlug(rawSlug);
      if (slug === ENGRAM_CORE_SLUG) {
        throw new BuzzValidationError(
          'Cannot tombstone "core" engram; call memory.set("core", "") instead',
          { field: "slug" },
        );
      }
      const peer = await resolvePeer(options?.peerPubkey);
      const nip44 = requireNip44();
      const dTag = await deriveDTag(peer, slug);
      const plaintext = serializeEngramBody({ kind: "memory", slug, value: null });
      const ciphertext = await nip44.encrypt(peer, plaintext);
      return transport.publishReceipt(
        buildEngramEvent(dTag, ciphertext),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },
  };
}

export function memoryActions(transport: BuzzTransport): { readonly memory: MemoryActions } {
  return { memory: createMemoryActions(transport) };
}
