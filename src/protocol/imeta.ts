import type { BlobDescriptor, MediaAttachment, Sha256Hex, Tag } from "./types.js";

/** Build a NIP-92 `imeta` tag from a Blossom `BlobDescriptor`. */
export function buildImetaTag(
  descriptor: BlobDescriptor,
  options?: { readonly alt?: string },
): Tag {
  const tag: string[] = [
    "imeta",
    `url ${descriptor.url}`,
    `m ${descriptor.type}`,
    `x ${descriptor.sha256}`,
    `size ${descriptor.size}`,
  ];
  if (descriptor.dim !== undefined) tag.push(`dim ${descriptor.dim}`);
  if (descriptor.blurhash !== undefined) tag.push(`blurhash ${descriptor.blurhash}`);
  if (descriptor.thumb !== undefined) tag.push(`thumb ${descriptor.thumb}`);
  if (descriptor.duration !== undefined) tag.push(`duration ${descriptor.duration}`);
  if (options?.alt !== undefined) tag.push(`alt ${options.alt}`);
  return tag;
}

/** Parse a single NIP-92 `imeta` tag into a `MediaAttachment`, or `undefined` if malformed. */
export function parseImetaTag(tag: Tag): MediaAttachment | undefined {
  if (tag[0] !== "imeta" || tag.length < 2) return undefined;
  let url: string | undefined;
  let mimeType: string | undefined;
  let sha256: Sha256Hex | undefined;
  let size: number | undefined;
  let dim: string | undefined;
  let blurhash: string | undefined;
  let thumb: string | undefined;
  let duration: number | undefined;
  let alt: string | undefined;

  for (let i = 1; i < tag.length; i++) {
    const entry = tag[i];
    if (entry === undefined) continue;
    const space = entry.indexOf(" ");
    if (space <= 0) continue;
    const key = entry.slice(0, space);
    const val = entry.slice(space + 1);
    if (key === "url") url = val;
    else if (key === "m") mimeType = val;
    else if (key === "x" && /^[0-9a-fA-F]{64}$/.test(val)) sha256 = val.toLowerCase() as Sha256Hex;
    else if (key === "size") {
      const n = Number.parseInt(val, 10);
      if (Number.isFinite(n) && n >= 0) size = n;
    } else if (key === "dim") dim = val;
    else if (key === "blurhash") blurhash = val;
    else if (key === "thumb") thumb = val;
    else if (key === "duration") {
      const n = Number.parseFloat(val);
      if (Number.isFinite(n) && n >= 0) duration = n;
    } else if (key === "alt") alt = val;
  }

  if (url === undefined) return undefined;
  return {
    url,
    ...(mimeType !== undefined ? { mimeType } : {}),
    ...(sha256 !== undefined ? { sha256 } : {}),
    ...(size !== undefined ? { size } : {}),
    ...(dim !== undefined ? { dim } : {}),
    ...(blurhash !== undefined ? { blurhash } : {}),
    ...(thumb !== undefined ? { thumb } : {}),
    ...(duration !== undefined ? { duration } : {}),
    ...(alt !== undefined ? { alt } : {}),
  };
}

/** Extract all valid `MediaAttachment`s from an event's tags. */
export function extractMediaAttachments(tags: readonly Tag[]): MediaAttachment[] {
  const out: MediaAttachment[] = [];
  for (const tag of tags) {
    const parsed = parseImetaTag(tag);
    if (parsed !== undefined) out.push(parsed);
  }
  return out;
}
