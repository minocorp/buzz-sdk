import { utf8ToBytes } from "@noble/hashes/utils";
import { BuzzValidationError } from "../errors.js";
import { normalizeChannelId } from "./crypto.js";
import { KIND } from "./kinds.js";
import type { NostrEvent, Tag, UnsignedEvent } from "./types.js";

export const PROJECT_D_MAX_LEN = 1024;
export const PROJECT_MEMBER_CAP = 64;
export const PROJECT_NAME_MAX = 256;
export const PROJECT_DESCRIPTION_MAX = 2048;
export const PROJECT_CHANNEL_MAX = 256;
export const PROJECT_VISIBILITY_MAX = 256;

const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;

export interface ProjectMemberCoord {
  readonly coord: string;
  readonly hint?: string;
}

/** Parse a canonical `30617:<64-lower-hex>:<repo-d>` project member coordinate. */
export function parseProjectMemberCoord(coord: string, hint?: string): ProjectMemberCoord {
  const firstColon = coord.indexOf(":");
  if (firstColon === -1) {
    throw new BuzzValidationError(
      "member coordinate must start with '30617:' (rule: member-coordinate-malformed)",
    );
  }
  const secondColon = coord.indexOf(":", firstColon + 1);
  if (secondColon === -1) {
    throw new BuzzValidationError(
      "member coordinate must have 3 colon-separated parts (rule: member-coordinate-malformed)",
    );
  }
  const kindPart = coord.slice(0, firstColon);
  const ownerPart = coord.slice(firstColon + 1, secondColon);
  const repoD = coord.slice(secondColon + 1);

  if (kindPart !== "30617") {
    throw new BuzzValidationError(
      `member coordinate must start with '30617:' (got ${JSON.stringify(kindPart)}) (rule: member-coordinate-malformed)`,
    );
  }
  if (!LOWER_HEX_64_RE.test(ownerPart)) {
    throw new BuzzValidationError(
      "member owner must be 64 lowercase hex characters (rule: member-coordinate-malformed)",
    );
  }
  if (repoD.length === 0) {
    throw new BuzzValidationError(
      "member coordinate repo-d must not be empty (rule: member-coordinate-malformed)",
    );
  }
  return {
    coord: `30617:${ownerPart}:${repoD}`,
    ...(hint !== undefined ? { hint } : {}),
  };
}

/**
 * Layer A validator: enforce all 8 NIP-MP ingest rules on a `kind:30621` tag list.
 * Matches `crates/buzz-sdk/src/builders.rs::validate_project_envelope`.
 */
export function validateProjectEnvelope(tags: readonly Tag[], _content: string = ""): void {
  const dTags = tags.filter((t) => t[0] === "d");
  if (dTags.length !== 1) {
    throw new BuzzValidationError("project must have exactly one 'd' tag (rule: d-cardinality)");
  }
  const dVal = dTags[0]?.[1] ?? "";
  if (dVal.length === 0) {
    throw new BuzzValidationError("project 'd' tag must not be empty (rule: d-empty)");
  }
  if (utf8ToBytes(dVal).length > PROJECT_D_MAX_LEN) {
    throw new BuzzValidationError(
      `project 'd' tag exceeds ${PROJECT_D_MAX_LEN} bytes (rule: d-length)`,
    );
  }

  const aTags = tags.filter((t) => t[0] === "a");
  if (aTags.length > PROJECT_MEMBER_CAP) {
    throw new BuzzValidationError(
      `project exceeds member cap of ${PROJECT_MEMBER_CAP} (got ${aTags.length}) (rule: member-cap)`,
    );
  }

  for (const a of aTags) {
    const valCount = a.length - 1;
    if (valCount < 1 || valCount > 2) {
      throw new BuzzValidationError(
        `member 'a' tag must have 1 or 2 value elements (got ${valCount}) (rule: member-tag-arity)`,
      );
    }
  }

  const seenCoords = new Set<string>();
  for (const a of aTags) {
    const coordVal = a[1] ?? "";
    parseProjectMemberCoord(coordVal);
    if (seenCoords.has(coordVal)) {
      throw new BuzzValidationError(
        `duplicate member coordinate ${JSON.stringify(coordVal)} (rule: member-duplicate)`,
      );
    }
    seenCoords.add(coordVal);
  }

  const singletons: readonly (readonly [string, number])[] = [
    ["name", PROJECT_NAME_MAX],
    ["description", PROJECT_DESCRIPTION_MAX],
    ["buzz-channel", PROJECT_CHANNEL_MAX],
    ["buzz-visibility", PROJECT_VISIBILITY_MAX],
  ];
  for (const [field, maxBytes] of singletons) {
    const matches = tags.filter((t) => t[0] === field);
    if (matches.length > 1) {
      throw new BuzzValidationError(
        `project must have at most one '${field}' tag (rule: metadata-cardinality)`,
      );
    }
    const first = matches[0];
    if (first !== undefined) {
      const val = first[1] ?? "";
      if (utf8ToBytes(val).length > maxBytes) {
        throw new BuzzValidationError(
          `'${field}' tag exceeds ${maxBytes} bytes (rule: metadata-length)`,
        );
      }
    }
  }
}

/** Layer A raw builder for `kind:30621`. */
export function buildProjectWithTags(content: string, tags: readonly Tag[]): UnsignedEvent {
  validateProjectEnvelope(tags, content);
  return {
    kind: KIND.PROJECT,
    tags: tags.map((t) => [...t]),
    content,
  };
}

export interface ProjectInput {
  readonly slug: string;
  readonly name?: string;
  readonly description?: string;
  readonly members?: readonly (string | ProjectMemberCoord)[];
  readonly channelId?: string;
  readonly visibility?: "listed" | "unlisted";
}

/** Layer B writer-policy builder for `kind:30621`. */
export function buildProject(input: ProjectInput): UnsignedEvent {
  if (input.slug.length === 0 || utf8ToBytes(input.slug).length > PROJECT_D_MAX_LEN) {
    throw new BuzzValidationError(`project slug must be 1..=${PROJECT_D_MAX_LEN} bytes`, {
      field: "slug",
    });
  }
  const tags: Tag[] = [["d", input.slug]];
  if (input.name !== undefined) tags.push(["name", input.name]);
  if (input.description !== undefined) tags.push(["description", input.description]);
  if (input.members !== undefined) {
    for (const member of input.members) {
      const parsed =
        typeof member === "string"
          ? parseProjectMemberCoord(member)
          : parseProjectMemberCoord(member.coord, member.hint);
      tags.push(parsed.hint !== undefined ? ["a", parsed.coord, parsed.hint] : ["a", parsed.coord]);
    }
  }
  if (input.channelId !== undefined) {
    tags.push(["buzz-channel", normalizeChannelId(input.channelId, "channelId")]);
  }
  if (input.visibility !== undefined) {
    if (input.visibility !== "listed" && input.visibility !== "unlisted") {
      throw new BuzzValidationError("buzz-visibility must be 'listed' or 'unlisted'", {
        field: "visibility",
      });
    }
    tags.push(["buzz-visibility", input.visibility]);
  }
  return buildProjectWithTags("", tags);
}

export interface ProjectRecord {
  readonly slug: string;
  readonly ownerPubkey: string;
  readonly name?: string;
  readonly description?: string;
  readonly members: readonly ProjectMemberCoord[];
  readonly channelId?: string;
  readonly visibility?: string;
  readonly createdAt: number;
  readonly raw: NostrEvent;
}

/** Decode a valid `kind:30621` project event. */
export function decodeProject(event: NostrEvent): ProjectRecord | undefined {
  if (event.kind !== KIND.PROJECT) return undefined;
  try {
    validateProjectEnvelope(event.tags, event.content);
  } catch {
    return undefined;
  }
  let slug = "";
  let name: string | undefined;
  let description: string | undefined;
  let channelId: string | undefined;
  let visibility: string | undefined;
  const members: ProjectMemberCoord[] = [];
  for (const tag of event.tags) {
    if (tag[0] === "d" && tag[1] !== undefined) slug = tag[1];
    else if (tag[0] === "name" && tag[1] !== undefined) name = tag[1];
    else if (tag[0] === "description" && tag[1] !== undefined) description = tag[1];
    else if (tag[0] === "buzz-channel" && tag[1] !== undefined) channelId = tag[1];
    else if (tag[0] === "buzz-visibility" && tag[1] !== undefined) visibility = tag[1];
    else if (tag[0] === "a" && tag[1] !== undefined) {
      members.push(parseProjectMemberCoord(tag[1], tag[2]));
    }
  }
  return {
    slug,
    ownerPubkey: event.pubkey,
    ...(name !== undefined ? { name } : {}),
    ...(description !== undefined ? { description } : {}),
    members,
    ...(channelId !== undefined ? { channelId } : {}),
    ...(visibility !== undefined ? { visibility } : {}),
    createdAt: event.created_at,
    raw: event,
  };
}
