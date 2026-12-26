import { normalizeEventId } from "./crypto.js";
import type { EventIdHex, Tag, ThreadRef } from "./types.js";

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

export interface ThreadMarkers {
  readonly root?: EventIdHex;
  readonly reply?: EventIdHex;
}

/**
 * Parse NIP-10 `root` / `reply` markers from raw event tags.
 * Matches `crates/buzz-core/src/nip10.rs`: only `["e", <64-hex>, <relay>, "root"|"reply"]`
 * counts, and the last valid occurrence of each marker wins.
 */
export function parseThreadMarkers(tags: readonly Tag[]): ThreadMarkers {
  let root: EventIdHex | undefined;
  let reply: EventIdHex | undefined;
  for (const tag of tags) {
    if (tag.length >= 4 && tag[0] === "e") {
      const id = tag[1];
      const marker = tag[3];
      if (id !== undefined && HEX_64_RE.test(id)) {
        const lower = id.toLowerCase() as EventIdHex;
        if (marker === "root") root = lower;
        else if (marker === "reply") reply = lower;
      }
    }
  }
  return {
    ...(root !== undefined ? { root } : {}),
    ...(reply !== undefined ? { reply } : {}),
  };
}

/**
 * Collapse NIP-10 markers into `{ rootId, parentId }`, or `undefined` if top-level.
 *
 * - `root` + `reply` -> `{ rootId: root, parentId: reply }`
 * - `reply` only -> `{ rootId: reply, parentId: reply }` (direct reply to root)
 * - `root` only or neither -> `undefined` (top-level; lone `root` never anchors a reply)
 */
export function resolveThread(
  markers: ThreadMarkers,
): Readonly<{ rootId: EventIdHex; parentId: EventIdHex }> | undefined {
  if (markers.reply === undefined) return undefined;
  return {
    rootId: markers.root ?? markers.reply,
    parentId: markers.reply,
  };
}

/** Build canonical NIP-10 `e` tags for a `ThreadRef`. */
export function buildThreadTags(ref: ThreadRef): Tag[] {
  const root = normalizeEventId(ref.rootEventId, "rootEventId");
  const parent = normalizeEventId(ref.parentEventId, "parentEventId");
  if (root === parent) {
    return [["e", root, "", "reply"]];
  }
  return [
    ["e", root, "", "root"],
    ["e", parent, "", "reply"],
  ];
}
