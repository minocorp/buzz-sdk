import { utf8ToBytes } from "@noble/hashes/utils";
import { BuzzValidationError } from "../../errors.js";
import { normalizeChannelId, normalizeEventId } from "../crypto.js";
import { KIND } from "../kinds.js";
import type { ChannelIdInput, EventIdInput, Tag, UnsignedEvent } from "../types.js";
import { MAX_MESSAGE_CONTENT_BYTES } from "./message.js";

/** Compute a `created_at` guaranteed to supersede `headCreatedAt` (monotonic +1s bump). */
export function canvasWriteCreatedAt(
  headCreatedAt?: number,
  nowSec: number = Math.floor(Date.now() / 1000),
): number {
  if (headCreatedAt === undefined) return nowSec;
  return Math.max(nowSec, headCreatedAt + 1);
}

/** Check whether our canvas write survived in the newest-first revision chain. */
export function canvasWriteSurvived(
  ourEventId: string,
  revisions: readonly Readonly<{ eventId: string; prevEventId?: string }>[],
): boolean {
  const target = ourEventId.toLowerCase();
  return revisions.some((rev) => rev.eventId.toLowerCase() === target);
}

/** Build a channel canvas update event (`kind:40100`), optionally with CAS `prev` head. */
export function buildSetCanvas(input: {
  readonly channelId: ChannelIdInput;
  readonly content: string;
  readonly expectedEventId?: EventIdInput;
  readonly headCreatedAt?: number;
  readonly nowSec?: number;
}): UnsignedEvent {
  const bytes = utf8ToBytes(input.content).length;
  if (bytes > MAX_MESSAGE_CONTENT_BYTES) {
    throw new BuzzValidationError(
      `canvas content exceeds ${MAX_MESSAGE_CONTENT_BYTES} bytes (got ${bytes})`,
      { field: "content" },
    );
  }
  const tags: Tag[] = [["h", normalizeChannelId(input.channelId)]];
  if (input.expectedEventId !== undefined) {
    tags.push(["prev", normalizeEventId(input.expectedEventId, "expectedEventId")]);
  }
  return {
    kind: KIND.CANVAS,
    created_at: canvasWriteCreatedAt(input.headCreatedAt, input.nowSec),
    tags,
    content: input.content,
  };
}
