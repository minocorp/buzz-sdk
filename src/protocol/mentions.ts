import { decodeNprofile, normalizePubkey } from "./crypto.js";
import type { PubkeyHex } from "./types.js";

export const MENTION_CAP = 50;

export interface MentionProfile {
  readonly pubkey: string;
  readonly contentJson: string;
}

const NAME_CHAR_RE = /^[a-zA-Z0-9._-]$/;
const BOUNDARY_CHARS = new Set([
  " ",
  "\t",
  "\n",
  "\r",
  ",",
  ";",
  ".",
  "!",
  "?",
  ":",
  ")",
  "]",
  "}",
]);

function isAsciiWs(ch: string | undefined): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v";
}

function isWordBoundary(rest: string): boolean {
  if (rest.length === 0) return true;
  const first = rest[0];
  return first !== undefined && BOUNDARY_CHARS.has(first);
}

/**
 * Strip fenced code blocks (```...```) and inline code spans (`...`) for mention scanning.
 * Replaces code regions with spaces while preserving line boundaries.
 */
export function stripCodeRegions(content: string): string {
  let out = "";
  let i = 0;
  const len = content.length;

  while (i < len) {
    if (content.startsWith("```", i)) {
      const close = content.indexOf("```", i + 3);
      if (close !== -1) {
        out += " ";
        i = close + 3;
        continue;
      }
      // Unclosed fence consumes the rest of the message
      out += " ";
      break;
    }
    if (content[i] === "`") {
      let ticks = 1;
      while (i + ticks < len && content[i + ticks] === "`") ticks += 1;
      const delim = "`".repeat(ticks);
      const close = content.indexOf(delim, i + ticks);
      if (close !== -1) {
        out += " ";
        i = close + ticks;
        continue;
      }
    }
    out += content[i] ?? "";
    i += 1;
  }

  return out;
}

/** Extract lowercased single-word `@mention` names (excludes emails like `user@host`). */
export function extractAtNames(content: string): string[] {
  if (content.length === 0 || !content.includes("@")) return [];
  const names: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < content.length; i++) {
    if (content[i] !== "@") continue;
    if (i > 0 && !isAsciiWs(content[i - 1])) continue;
    let end = i + 1;
    while (end < content.length && NAME_CHAR_RE.test(content[end] ?? "")) {
      end += 1;
    }
    if (end > i + 1) {
      const lower = content.slice(i + 1, end).toLowerCase();
      if (!seen.has(lower)) {
        seen.add(lower);
        names.push(lower);
      }
    }
  }
  return names;
}

/**
 * Extract `@mention` names using known member names (longest-first for multi-word display names),
 * falling back to single-word tokens.
 */
export function extractAtMentionsWithKnown(
  content: string,
  knownNames: readonly string[],
): string[] {
  if (content.length === 0 || !content.includes("@")) return [];
  const sorted = knownNames
    .filter((n) => n.trim().length > 0)
    .slice()
    .sort((a, b) => b.length - a.length);

  const names: string[] = [];
  const seen = new Set<string>();

  for (let i = 0; i < content.length; i++) {
    if (content[i] !== "@") continue;
    if (i > 0 && !isAsciiWs(content[i - 1])) continue;
    const rest = content.slice(i + 1);
    if (rest.length === 0) continue;

    const restLower = rest.toLowerCase();
    let matched: string | undefined;
    for (const known of sorted) {
      const knownLower = known.toLowerCase();
      if (restLower.startsWith(knownLower) && isWordBoundary(rest.slice(known.length))) {
        matched = knownLower;
        break;
      }
    }

    if (matched === undefined) {
      let end = 0;
      while (end < rest.length && NAME_CHAR_RE.test(rest[end] ?? "")) {
        end += 1;
      }
      if (end === 0) continue;
      matched = rest.slice(0, end).toLowerCase();
    }

    if (!seen.has(matched)) {
      seen.add(matched);
      names.push(matched);
    }
  }

  return names;
}

/** Match extracted `@names` against channel member kind:0 profiles (profile-input order). */
export function matchNamesToProfiles(
  names: readonly string[],
  profiles: readonly MentionProfile[],
): PubkeyHex[] {
  if (names.length === 0) return [];
  const lowerNames = new Set(names.map((n) => n.toLowerCase()));
  const out: PubkeyHex[] = [];
  for (const profile of profiles) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(profile.contentJson);
    } catch {
      continue;
    }
    if (typeof parsed !== "object" || parsed === null) continue;
    const rec = parsed as Record<string, unknown>;
    const candidate =
      typeof rec.display_name === "string"
        ? rec.display_name
        : typeof rec.name === "string"
          ? rec.name
          : "";
    if (candidate.length === 0) continue;
    if (lowerNames.has(candidate.toLowerCase())) {
      out.push(profile.pubkey.toLowerCase() as PubkeyHex);
    }
  }
  return out;
}

/** Extract NIP-27 inline `nostr:npub1...` and `nostr:nprofile1...` pubkeys (ignoring code regions). */
export function extractNostrUris(content: string): PubkeyHex[] {
  const cleaned = stripCodeRegions(content);
  const matches = cleaned.matchAll(
    /nostr:((?:npub|nprofile)1[023456789acdefghjklmnpqrstuvwxyz]+)/gi,
  );
  const out: PubkeyHex[] = [];
  const seen = new Set<string>();
  for (const match of matches) {
    const entity = match[1]?.toLowerCase();
    if (!entity) continue;
    try {
      const pk = entity.startsWith("npub1")
        ? normalizePubkey(entity)
        : decodeNprofile(entity).pubkey;
      if (!seen.has(pk)) {
        seen.add(pk);
        out.push(pk);
      }
    } catch {
      // Ignore malformed NIP-27 references in prose
    }
  }
  return out;
}

/** Normalize, deduplicate, and optionally exclude `senderPubkey` from mention pubkeys. */
export function normalizeMentionPubkeys(
  pubkeys: readonly string[],
  senderPubkey?: string,
): PubkeyHex[] {
  const sender = senderPubkey !== undefined ? normalizePubkey(senderPubkey) : undefined;
  const seen = new Set<string>();
  const out: PubkeyHex[] = [];
  for (const pk of pubkeys) {
    const normalized = normalizePubkey(pk, "mention");
    if (sender !== undefined && normalized === sender) continue;
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out;
}

/** Merge auto-resolved pubkeys into explicit mentions, respecting `cap` (default 50). */
export function mergeMentions(
  explicit: readonly PubkeyHex[],
  autoResolved: readonly PubkeyHex[],
  cap: number = MENTION_CAP,
): PubkeyHex[] {
  const out: PubkeyHex[] = explicit.slice(0, cap);
  const seen = new Set<string>(out);
  for (const pk of autoResolved) {
    if (out.length >= cap) break;
    if (!seen.has(pk)) {
      seen.add(pk);
      out.push(pk);
    }
  }
  return out;
}
