import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { BuzzValidationError } from "../src/errors.js";
import {
  buildChannelWindowFilter,
  buildCreateChannel,
  buildDiffMessage,
  buildMessage,
  buildMessageLink,
  buildProject,
  buildProjectWithTags,
  buildReaction,
  buildSetCanvas,
  canvasWriteCreatedAt,
  computeNipOaAuthTag,
  decodeChannelMetadata,
  decodeChannelWindowResponse,
  decodeMessage,
  decodeNsec,
  decryptEngramContent,
  deriveEngramDTag,
  encodeNote,
  encodeNpub,
  encodeNsec,
  encryptEngramEvent,
  executesWithoutDedup,
  extractAtMentionsWithKnown,
  extractAtNames,
  extractNostrUris,
  generateSecretKey,
  getPublicKey,
  KIND,
  matchNamesToProfiles,
  mergeMentions,
  nip44CalcPaddedLen,
  nip44ConversationKey,
  nip44Decrypt,
  nip44Encrypt,
  normalizeChannelId,
  normalizeEngramSlug,
  normalizeEventId,
  normalizeMentionPubkeys,
  normalizePubkey,
  parseBatchMembersResult,
  parseBuzzLink,
  parseEngramBody,
  parseNipOaAuthTag,
  parseThreadMarkers,
  resolveThread,
  signEventWithSecretKey,
  stripCodeRegions,
  validateEngramSlug,
  validateProjectEnvelope,
  verifyEventSignature,
  verifyNipOaAuthTag,
} from "../src/protocol/index.js";
import type { NostrEvent, Tag } from "../src/protocol/types.js";

const SAMPLE_CHANNEL = "3580ca9b-47b4-4af9-b22a-1068778f26c6";

describe("NIP-01 / NIP-19 / NIP-44 crypto primitives", () => {
  it("signs and verifies NIP-01 events and rejects tampered signatures", () => {
    const sk = generateSecretKey();
    const pk = getPublicKey(sk);
    const ev = signEventWithSecretKey(
      { kind: KIND.STREAM_MESSAGE, tags: [["h", SAMPLE_CHANNEL]], content: "hello" },
      sk,
      1_750_000_000,
    );
    expect(ev.pubkey).toBe(pk);
    expect(ev.created_at).toBe(1_750_000_000);
    expect(verifyEventSignature(ev)).toBe(true);
    expect(verifyEventSignature({ ...ev, content: "tampered" })).toBe(false);
  });

  it("round-trips npub, nsec, and note bech32 encodings", () => {
    const sk = generateSecretKey();
    const pk = getPublicKey(sk);
    const npub = encodeNpub(pk);
    expect(npub.startsWith("npub1")).toBe(true);
    expect(normalizePubkey(npub)).toBe(pk);

    const nsec = encodeNsec(Buffer.from(sk).toString("hex"));
    expect(nsec.startsWith("nsec1")).toBe(true);
    expect(Buffer.from(decodeNsec(nsec)).toString("hex")).toBe(Buffer.from(sk).toString("hex"));

    const eventId = "a".repeat(64);
    const note = encodeNote(eventId);
    expect(normalizeEventId(note)).toBe(eventId);
  });

  it("encrypts and decrypts NIP-44 v2 payloads symmetrically and rejects tampering", () => {
    const aliceSk = generateSecretKey();
    const bobSk = generateSecretKey();
    const alicePk = getPublicKey(aliceSk);
    const bobPk = getPublicKey(bobSk);

    const kAB = nip44ConversationKey(aliceSk, bobPk);
    const kBA = nip44ConversationKey(bobSk, alicePk);
    expect(Buffer.from(kAB).toString("hex")).toBe(Buffer.from(kBA).toString("hex"));

    for (const msg of ["a", "hello buzz!", "한글 UTF-8 🚀".repeat(50)]) {
      const cipher = nip44Encrypt(msg, kAB);
      expect(nip44Decrypt(cipher, kBA)).toBe(msg);
    }

    const tampered = `${nip44Encrypt("secret", kAB).slice(0, -4)}AAAA`;
    expect(() => nip44Decrypt(tampered, kBA)).toThrow(BuzzValidationError);
    expect(nip44CalcPaddedLen(1)).toBe(32);
    expect(nip44CalcPaddedLen(32)).toBe(32);
    expect(nip44CalcPaddedLen(33)).toBe(64);
    expect(nip44CalcPaddedLen(257)).toBe(320);
  });
});

describe("NIP-10 thread markers", () => {
  const idA = "a".repeat(64);
  const idB = "b".repeat(64);

  it("matches buzz-core nip10.rs resolution rules", () => {
    expect(resolveThread(parseThreadMarkers([]))).toBeUndefined();
    expect(resolveThread(parseThreadMarkers([["e", idA]]))).toBeUndefined();
    expect(resolveThread(parseThreadMarkers([["e", idA, "", "root"]]))).toBeUndefined();
    expect(resolveThread(parseThreadMarkers([["e", idA, "", "reply"]]))).toEqual({
      rootId: idA,
      parentId: idA,
    });
    expect(
      resolveThread(
        parseThreadMarkers([
          ["e", idA, "", "root"],
          ["e", idB, "", "reply"],
        ]),
      ),
    ).toEqual({ rootId: idA, parentId: idB });
    expect(resolveThread(parseThreadMarkers([["e", "bad-id", "", "reply"]]))).toBeUndefined();
  });
});

describe("NIP-OA owner attestation", () => {
  it("computes, parses, verifies conditions, and rejects self-attestation", () => {
    const ownerSk = generateSecretKey();
    const agentSk = generateSecretKey();
    const agentPk = getPublicKey(agentSk);

    const auth = computeNipOaAuthTag(ownerSk, agentPk, "kind=9&created_at>100&created_at<200");
    expect(verifyNipOaAuthTag(auth.json, agentPk, { kind: 9, createdAt: 150 }).ownerPubkey).toBe(
      getPublicKey(ownerSk),
    );
    expect(() => verifyNipOaAuthTag(auth.json, agentPk, { kind: 7, createdAt: 150 })).toThrow(
      BuzzValidationError,
    );
    expect(() => computeNipOaAuthTag(ownerSk, getPublicKey(ownerSk))).toThrow(BuzzValidationError);
    expect(() => computeNipOaAuthTag(ownerSk, agentPk, "kind=09")).toThrow(BuzzValidationError);
    expect(() => computeNipOaAuthTag(ownerSk, agentPk, "kind=9 ")).toThrow(BuzzValidationError);

    const shorthand = `[auth,${auth.ownerPubkey},,${auth.signature}]`;
    expect(parseNipOaAuthTag(shorthand, { allowShorthand: true }).ownerPubkey).toBe(
      auth.ownerPubkey,
    );
  });
});

describe("NIP-AE agent engrams", () => {
  it("validates slugs, derives deterministic d-tags, rejects duplicate JSON keys, and round-trips", () => {
    expect(normalizeEngramSlug("core")).toBe("core");
    expect(normalizeEngramSlug("deploy/state")).toBe("mem/deploy/state");
    expect(() => validateEngramSlug("mem/Upper")).toThrow(BuzzValidationError);
    expect(() => validateEngramSlug("mem/")).toThrow(BuzzValidationError);
    expect(() => validateEngramSlug("other/foo")).toThrow(BuzzValidationError);

    const ownerSk = generateSecretKey();
    const agentSk = generateSecretKey();
    const kC = nip44ConversationKey(agentSk, getPublicKey(ownerSk));
    const d1 = deriveEngramDTag(kC, "mem/notes");
    const d2 = deriveEngramDTag(kC, "mem/notes");
    expect(d1).toBe(d2);
    expect(d1).toHaveLength(64);

    const ev = encryptEngramEvent(kC, {
      kind: "memory",
      slug: "mem/notes",
      value: "remember this",
    });
    expect(ev.kind).toBe(KIND.AGENT_ENGRAM);
    expect(decryptEngramContent(kC, ev.content)).toEqual({
      kind: "memory",
      slug: "mem/notes",
      value: "remember this",
    });

    expect(() => parseEngramBody('{"slug":"core","profile":"a","profile":"b"}')).toThrow(
      BuzzValidationError,
    );
  });
});

describe("Mentions and code-block stripping", () => {
  it("ignores code regions, emails, and resolves multi-word display names", () => {
    const text = "Hey @Alice Smith and @bob (not test@example.org or `@carol` or ```\n@dave\n```)";
    const stripped = stripCodeRegions(text);
    expect(extractAtNames(stripped)).toEqual(["alice", "bob"]);
    expect(extractAtMentionsWithKnown(stripped, ["Alice Smith", "Bob"])).toEqual([
      "alice smith",
      "bob",
    ]);

    const pkA = "a".repeat(64);
    const pkB = "b".repeat(64);
    const matched = matchNamesToProfiles(
      ["alice smith", "bob"],
      [
        { pubkey: pkB, contentJson: JSON.stringify({ name: "Bob" }) },
        { pubkey: pkA, contentJson: JSON.stringify({ display_name: "Alice Smith" }) },
      ],
    );
    expect(matched).toEqual([pkB, pkA]);

    const sk = generateSecretKey();
    const pk = getPublicKey(sk);
    const uriText = `ping nostr:${encodeNpub(pk)} and \`nostr:${encodeNpub(pk)}\``;
    expect(extractNostrUris(uriText)).toEqual([pk]);
    expect(normalizeMentionPubkeys([pk, pkA], pk)).toEqual([pkA]);
    expect(mergeMentions([pkA as never], [pkB as never], 1)).toEqual([pkA]);
  });
});

describe("NIP-MP Golden Fixtures (block/buzz/docs/nips/NIP-MP.fixtures.json)", () => {
  interface MpFixtureFile {
    cases: Array<{
      name: string;
      expect: "accept" | "reject";
      reject_rules?: string[];
      template: { kind: number; content: string; tags: string[][] };
    }>;
  }

  const fixturePath = join(process.cwd(), "tests", "fixtures", "NIP-MP.fixtures.json");
  const fixtures = JSON.parse(readFileSync(fixturePath, "utf8")) as MpFixtureFile;

  for (const tc of fixtures.cases) {
    it(`fixture case: ${tc.name} (${tc.expect})`, () => {
      if (tc.expect === "accept") {
        expect(() => validateProjectEnvelope(tc.template.tags, tc.template.content)).not.toThrow();
        const built = buildProjectWithTags(tc.template.content, tc.template.tags);
        expect(built.kind).toBe(KIND.PROJECT);
      } else {
        expect(() => validateProjectEnvelope(tc.template.tags, tc.template.content)).toThrow(
          BuzzValidationError,
        );
      }
    });
  }

  it("builds a policy-validated project with buildProject", () => {
    const ev = buildProject({
      slug: "platform",
      name: "Platform",
      members: [`30617:${"a".repeat(64)}:buzz`],
      channelId: SAMPLE_CHANNEL,
      visibility: "listed",
    });
    expect(ev.kind).toBe(KIND.PROJECT);
  });
});

describe("Builders, decoders, links, and kind classification", () => {
  it("builds and decodes messages, channels, canvas, NIP-CW windows, and batch member receipts", () => {
    const sk = generateSecretKey();
    const msgTemplate = buildMessage({
      channelId: SAMPLE_CHANNEL,
      content: "hello world",
      mentions: ["a".repeat(64)],
      broadcast: true,
      nowMs: 1_750_000_000_123,
    });
    const signed = signEventWithSecretKey(msgTemplate, sk, 1_750_000_000);
    const decoded = decodeMessage(signed);
    expect(decoded.channelId).toBe(SAMPLE_CHANNEL);
    expect(decoded.subsecMs).toBe(123);
    expect(decoded.broadcast).toBe(true);
    expect(decoded.mentions).toEqual(["a".repeat(64)]);

    const diffEv = buildDiffMessage({
      channelId: SAMPLE_CHANNEL,
      diff: "+hello",
      meta: { repoUrl: "https://example.org/r", commitSha: "abcdef1" },
    });
    expect(diffEv.kind).toBe(KIND.STREAM_MESSAGE_DIFF);

    const { channelId, event: createCh } = buildCreateChannel({
      name: "#general",
      visibility: "open",
      joinRole: "guest",
    });
    expect(createCh.tags.some((t) => t[0] === "name" && t[1] === "general")).toBe(true);

    const metaEvent: NostrEvent = signEventWithSecretKey(
      {
        kind: KIND.NIP29_GROUP_METADATA,
        tags: [
          ["d", channelId],
          ["name", "general"],
          ["t", "stream"],
          ["join_role", "guest"],
          ["unlisted"],
          ["admin_adds"],
        ],
        content: "",
      },
      sk,
    );
    const ch = decodeChannelMetadata(metaEvent);
    expect(ch?.visibility).toBe("open");
    expect(ch?.joinRole).toBe("guest");
    expect(ch?.unlisted).toBe(true);
    expect(ch?.adminAdds).toBe(true);

    const batch = parseBatchMembersResult({
      status: "accepted",
      eventId: signed.id,
      event: signed,
      message: `members: {"added":["${"a".repeat(64)}"],"rejected":[{"reason":"policy","pubkeys":["${"b".repeat(64)}"]}]}`,
    });
    expect(batch.added).toEqual(["a".repeat(64)]);
    expect(batch.rejected).toHaveLength(1);

    const canvas = buildSetCanvas({
      channelId: SAMPLE_CHANNEL,
      content: "# Doc",
      expectedEventId: signed.id,
      headCreatedAt: 1000,
      nowSec: 999,
    });
    expect(canvas.created_at).toBe(1001);
    expect(canvasWriteCreatedAt(1000, 1000)).toBe(1001);

    const link = buildMessageLink(SAMPLE_CHANNEL, signed.id);
    expect(parseBuzzLink(link)).toEqual({
      type: "message",
      channelId: normalizeChannelId(SAMPLE_CHANNEL),
      eventId: signed.id,
    });

    const cwFilter = buildChannelWindowFilter({
      channelId: SAMPLE_CHANNEL,
      limit: 25,
      includeSummaries: true,
      includeAux: true,
    });
    expect(cwFilter.top_level).toBe(true);

    const boundsEv = signEventWithSecretKey(
      {
        kind: KIND.WINDOW_BOUNDS,
        tags: [
          ["d", `${SAMPLE_CHANNEL}:head`],
          ["h", SAMPLE_CHANNEL],
        ],
        content: JSON.stringify({
          has_more: true,
          next_cursor: { created_at: 1_750_000_000, id: signed.id },
        }),
      },
      sk,
    );
    const summaryEv = signEventWithSecretKey(
      {
        kind: KIND.THREAD_SUMMARY,
        tags: [
          ["e", signed.id],
          ["d", signed.id],
          ["h", SAMPLE_CHANNEL],
        ],
        content: JSON.stringify({
          reply_count: 2,
          descendant_count: 3,
          last_reply_at: 1_750_000_100,
          participants: [signed.pubkey],
        }),
      },
      sk,
    );
    const page = decodeChannelWindowResponse([signed, summaryEv, boundsEv], decodeMessage);
    expect(page.served).toBe(true);
    expect(page.messages).toHaveLength(1);
    expect(page.threadSummaries.get(signed.id)?.replyCount).toBe(2);
    expect(page.hasMore).toBe(true);
    expect(page.nextCursor?.id).toBe(signed.id);

    expect(executesWithoutDedup(KIND.MODERATION_BAN)).toBe(true);
    expect(executesWithoutDedup(KIND.IA_ARCHIVE_REQUEST)).toBe(true);
    expect(executesWithoutDedup(KIND.STREAM_MESSAGE)).toBe(false);

    const react = buildReaction({ targetEventId: signed.id, emoji: "🚀" });
    expect(react.kind).toBe(KIND.REACTION);
    expect((react.tags as Tag[]).some((t) => t[0] === "e" && t[1] === signed.id)).toBe(true);
  });
});
