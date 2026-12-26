import { buildCustomEmojiSet, buildEmojiEntry } from "../protocol/builders/reaction.js";
import {
  buildContactList,
  buildProfile,
  buildUserStatus,
  type ProfileInput,
} from "../protocol/builders/user.js";
import { normalizePubkey } from "../protocol/crypto.js";
import { decodeUserProfile } from "../protocol/decoders.js";
import { KIND } from "../protocol/kinds.js";
import type {
  CustomEmoji,
  NostrEvent,
  PubkeyHex,
  PubkeyInput,
  PublishReceipt,
  UserProfile,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface UsersActions {
  get(
    pubkeys: readonly PubkeyInput[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<UserProfile[]>;
  search(options: {
    readonly query: string;
    readonly limit?: number;
    readonly page?: number;
    readonly signal?: AbortSignal;
  }): Promise<UserProfile[]>;
  updateProfile(
    profile: ProfileInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  setStatus(options: {
    readonly text: string;
    readonly emoji?: string;
    readonly dTag?: string;
    readonly expiresAt?: number;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  nip05(
    name?: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<{
    readonly names: Readonly<Record<string, string>>;
    readonly relays?: Readonly<Record<string, readonly string[]>>;
  }>;
  setContacts(
    contacts: readonly Readonly<{ pubkey: PubkeyInput; relay?: string; petname?: string }>[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  addEmoji(
    shortcode: string,
    url: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  setEmojiSet(
    emojis: readonly CustomEmoji[],
    options?: { readonly dTag?: string; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  searchGifs(options: {
    readonly query: string;
    readonly limit?: number;
    readonly pos?: string;
    readonly signal?: AbortSignal;
  }): Promise<unknown>;
  reportGifShare(options: {
    readonly id: string;
    readonly query?: string;
    readonly signal?: AbortSignal;
  }): Promise<void>;
}

function mergeProfileEvents(events: readonly NostrEvent[]): UserProfile[] {
  const byPubkey = new Map<PubkeyHex, { profile?: NostrEvent; verified?: NostrEvent }>();
  for (const ev of events) {
    let entry = byPubkey.get(ev.pubkey);
    if (!entry) {
      entry = {};
      byPubkey.set(ev.pubkey, entry);
    }
    if (ev.kind === KIND.PROFILE) {
      if (!entry.profile || ev.created_at >= entry.profile.created_at) entry.profile = ev;
    } else if (ev.kind === KIND.VERIFIED_PROFILE) {
      if (!entry.verified || ev.created_at >= entry.verified.created_at) entry.verified = ev;
    }
  }
  const out: UserProfile[] = [];
  for (const entry of byPubkey.values()) {
    if (entry.profile !== undefined) {
      out.push(decodeUserProfile(entry.profile, entry.verified));
    }
  }
  return out;
}

export function createUsersActions(transport: BuzzTransport): UsersActions {
  return {
    async get(pubkeys, options): Promise<UserProfile[]> {
      if (pubkeys.length === 0) return [];
      const authors = pubkeys.map((pk) => normalizePubkey(pk, "pubkey"));
      const [profiles, verified] = await Promise.all([
        transport.query(
          { kinds: [KIND.PROFILE], authors, limit: authors.length },
          options?.signal ? { signal: options.signal } : undefined,
        ),
        transport.query(
          { kinds: [KIND.VERIFIED_PROFILE], "#d": authors, limit: authors.length },
          options?.signal ? { signal: options.signal } : undefined,
        ),
      ]);
      const verifiedByTarget = new Map<string, NostrEvent>();
      for (const v of verified) {
        const dTag = v.tags.find((t) => t[0] === "d")?.[1]?.toLowerCase();
        if (dTag) verifiedByTarget.set(dTag, v);
      }
      return profiles.map((p) => decodeUserProfile(p, verifiedByTarget.get(p.pubkey)));
    },

    async search(options): Promise<UserProfile[]> {
      const body: Record<string, unknown> = { query: options.query };
      if (options.limit !== undefined) body.limit = options.limit;
      if (options.page !== undefined) body.page = options.page;
      const events = await transport.http.requestJson<NostrEvent[]>({
        method: "POST",
        path: "/profiles/search",
        body: JSON.stringify(body),
        contentType: "application/json",
        auth: "nip98",
        retryable: true,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
      return mergeProfileEvents(Array.isArray(events) ? events : []);
    },

    updateProfile(profile, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildProfile(profile),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    setStatus(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildUserStatus(options),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    nip05(name, options) {
      return transport.http.requestJson({
        method: "GET",
        path: "/.well-known/nostr.json",
        ...(name !== undefined ? { query: { name } } : {}),
        auth: "none",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    setContacts(contacts, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildContactList(contacts),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    addEmoji(shortcode, url, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildEmojiEntry(shortcode, url),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    setEmojiSet(emojis, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildCustomEmojiSet(emojis, options?.dTag),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async searchGifs(options): Promise<unknown> {
      const info = await transport.info.requireExtension(
        "buzz-gif",
        options.signal ? { signal: options.signal } : undefined,
      );
      const path = info.gif?.search ?? "/gifs/search";
      const body: Record<string, unknown> = { q: options.query };
      if (options.limit !== undefined) body.limit = options.limit;
      if (options.pos !== undefined) body.pos = options.pos;
      return transport.http.requestJson({
        method: "POST",
        path,
        body: JSON.stringify(body),
        contentType: "application/json",
        auth: "nip98",
        retryable: true,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    async reportGifShare(options): Promise<void> {
      const info = await transport.info.requireExtension(
        "buzz-gif",
        options.signal ? { signal: options.signal } : undefined,
      );
      const path = info.gif?.share ?? "/gifs/share";
      await transport.http.requestJson({
        method: "POST",
        path,
        body: JSON.stringify({
          id: options.id,
          ...(options.query !== undefined ? { q: options.query } : {}),
        }),
        contentType: "application/json",
        auth: "nip98",
        retryable: false,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    },
  };
}

export function usersActions(transport: BuzzTransport): { readonly users: UsersActions } {
  return { users: createUsersActions(transport) };
}
