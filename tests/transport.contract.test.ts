import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { WebSocket, WebSocketServer } from "ws";
import {
  BuzzAuthError,
  BuzzCapabilityError,
  BuzzConflictError,
  BuzzDeliveryUnknownError,
  BuzzNotConnectedError,
  BuzzNotSentError,
  BuzzValidationError,
  connectBuzzClient,
  createBuzzClient,
  KIND,
  SecretKeySigner,
} from "../src/index.js";
import { DesktopProviderSigner, resolveLocalCredentials } from "../src/desktop/index.js";
import { createOperatorClient } from "../src/operator/index.js";
import {
  computeNipOaAuthTag,
  decodeBase64,
  generateSecretKey,
  getPublicKey,
  sha256Hex,
  signEventWithSecretKey,
  verifyEventSignature,
} from "../src/protocol/index.js";
import type { NostrEvent } from "../src/protocol/types.js";

const CHANNEL_ID = "3580ca9b-47b4-4af9-b22a-1068778f26c6";

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
  });
}

describe("Dual Transport, Policy Invariants (#5471), Realtime WS, Desktop & Operator", () => {
  const relaySk = generateSecretKey();
  const relayPk = getPublicKey(relaySk);
  const storedEvents: NostrEvent[] = [];
  const seenNip98Nonces = new Set<string>();
  const blobs = new Map<string, { data: Buffer; type: string }>();
  let fail429Once = false;
  let fail503Count = 0;
  let requireFiToken: string | undefined;
  const activeWsSockets = new Set<WebSocket>();

  let httpServer: ReturnType<typeof createServer>;
  let wss: WebSocketServer;
  let relayUrl = "";

  beforeAll(async () => {
    httpServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
      const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
      const body = await readBody(req);

      if (url.pathname === "/info") {
        res.writeHead(200, { "Content-Type": "application/nostr+json" });
        res.end(
          JSON.stringify({
            name: "Mock Buzz Relay",
            description: "Test relay",
            supported_nips: [1, 10, 11, 25, 29, 42, 50],
            supported_extensions: [
              "buzz-search-sort",
              "buzz-unlisted-channels",
              "buzz-admin-adds",
              "buzz-dm-agents",
            ],
            software: "buzz-mock",
            version: "0.1.0",
            self: relayPk,
            limitation: { auth_required: true, max_limit: 500 },
          }),
        );
        return;
      }

      // Verify NIP-FI if enabled
      if (requireFiToken !== undefined && !url.pathname.startsWith("/operator")) {
        const fi = req.headers["nostr-federated-identity"];
        if (fi !== `Bearer ${requireFiToken}`) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "evidence expired" }));
          return;
        }
      }

      // Verify NIP-98 on authenticated endpoints (except Blossom custom auth)
      if (
        url.pathname === "/events" ||
        url.pathname === "/query" ||
        url.pathname === "/count" ||
        url.pathname.startsWith("/operator/")
      ) {
        const auth = req.headers.authorization ?? "";
        if (!auth.startsWith("Nostr ")) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "missing NIP-98 header" }));
          return;
        }
        const nip98Json = Buffer.from(decodeBase64(auth.slice(6))).toString("utf8");
        const nip98 = JSON.parse(nip98Json) as NostrEvent;
        if (!verifyEventSignature(nip98) || nip98.kind !== KIND.HTTP_AUTH) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "invalid NIP-98 signature" }));
          return;
        }
        const nonce = nip98.tags.find((t) => t[0] === "nonce")?.[1];
        if (!nonce || seenNip98Nonces.has(nonce)) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "replayed NIP-98 nonce" }));
          return;
        }
        seenNip98Nonces.add(nonce);
        if (body.length > 0) {
          const payloadTag = nip98.tags.find((t) => t[0] === "payload")?.[1];
          if (payloadTag !== sha256Hex(body)) {
            res.writeHead(401, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "NIP-98 payload hash mismatch" }));
            return;
          }
        }
      }

      if (url.pathname === "/events" && req.method === "POST") {
        if (fail429Once) {
          fail429Once = false;
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "rate-limited: quota exceeded; retry in 0s" }));
          return;
        }
        if (fail503Count > 0) {
          fail503Count -= 1;
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "gateway unavailable" }));
          return;
        }
        const ev = JSON.parse(body.toString("utf8")) as NostrEvent;
        if (!verifyEventSignature(ev)) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({ accepted: false, event_id: ev.id, message: "invalid: bad sig" }),
          );
          return;
        }
        if (
          ev.kind === KIND.CANVAS &&
          ev.tags.some((t) => t[0] === "prev" && t[1] === "0".repeat(64))
        ) {
          res.writeHead(409, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "conflict: canvas head moved" }));
          return;
        }
        if (storedEvents.some((e) => e.id === ev.id)) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              accepted: true,
              event_id: ev.id,
              message: "duplicate: already stored",
            }),
          );
          return;
        }
        // NIP-33 parameterized replaceable replacement on (pubkey, kind, d)
        if (ev.kind >= 30_000 && ev.kind < 40_000) {
          const dVal = ev.tags.find((t) => t[0] === "d")?.[1];
          if (dVal !== undefined) {
            const idx = storedEvents.findIndex(
              (e) =>
                e.pubkey === ev.pubkey &&
                e.kind === ev.kind &&
                e.tags.some((t) => t[0] === "d" && t[1] === dVal),
            );
            if (idx !== -1) storedEvents.splice(idx, 1);
          }
        }
        storedEvents.push(ev);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ accepted: true, event_id: ev.id, message: "" }));
        return;
      }

      if (url.pathname === "/query" && req.method === "POST") {
        const filter = JSON.parse(body.toString("utf8")) as {
          kinds?: number[];
          authors?: string[];
          "#h"?: string[];
          "#d"?: string[];
        };
        const matched = storedEvents.filter((ev) => {
          if (filter.kinds && !filter.kinds.includes(ev.kind)) return false;
          if (filter.authors && !filter.authors.includes(ev.pubkey)) return false;
          const filterH = filter["#h"];
          if (filterH && !ev.tags.some((t) => t[0] === "h" && filterH.includes(t[1] ?? ""))) {
            return false;
          }
          const filterD = filter["#d"];
          if (filterD && !ev.tags.some((t) => t[0] === "d" && filterD.includes(t[1] ?? ""))) {
            return false;
          }
          return true;
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(matched));
        return;
      }

      if (url.pathname === "/count" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ count: 1, approximate: false }));
        return;
      }

      if (url.pathname === "/upload" && req.method === "PUT") {
        const hash = sha256Hex(body);
        if (req.headers["x-sha-256"] !== hash) {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "authentication failed" }));
          return;
        }
        const type = req.headers["content-type"] ?? "application/octet-stream";
        blobs.set(`${hash}.bin`, { data: body, type });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            url: `${relayUrl}/media/${hash}.bin`,
            sha256: hash,
            size: body.length,
            type,
            uploaded: Math.floor(Date.now() / 1000),
          }),
        );
        return;
      }

      if (url.pathname.startsWith("/media/") && req.method === "GET") {
        const key = url.pathname.slice("/media/".length);
        const blob = blobs.get(key);
        if (!blob) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { "Content-Type": blob.type });
        res.end(blob.data);
        return;
      }

      if (url.pathname === "/operator/communities" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ communities: ["community.example.org"] }));
        return;
      }

      res.writeHead(404);
      res.end();
    });

    wss = new WebSocketServer({ server: httpServer });
    wss.on("connection", (ws) => {
      activeWsSockets.add(ws);
      let authed = false;
      const challenge = "test-challenge-123";
      ws.send(JSON.stringify(["AUTH", challenge]));

      ws.on("close", () => activeWsSockets.delete(ws));
      ws.on("message", (raw) => {
        const msg = JSON.parse(raw.toString("utf8")) as unknown[];
        if (msg[0] === "AUTH") {
          const ev = msg[1] as NostrEvent;
          if (verifyEventSignature(ev) && ev.kind === KIND.AUTH) {
            authed = true;
            ws.send(JSON.stringify(["OK", ev.id, true, ""]));
          } else {
            ws.send(JSON.stringify(["OK", ev.id, false, "auth-required: invalid"]));
          }
          return;
        }
        if (!authed) return;
        if (msg[0] === "EVENT") {
          const ev = msg[1] as NostrEvent;
          storedEvents.push(ev);
          ws.send(JSON.stringify(["OK", ev.id, true, ""]));
        } else if (msg[0] === "REQ") {
          const subId = msg[1] as string;
          for (const ev of storedEvents) {
            if (ev.kind === KIND.STREAM_MESSAGE) {
              ws.send(JSON.stringify(["EVENT", subId, ev]));
            }
          }
          ws.send(JSON.stringify(["EOSE", subId]));
        }
      });
    });

    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", () => resolve()));
    const addr = httpServer.address() as AddressInfo;
    relayUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    for (const s of activeWsSockets) s.close();
    wss.close();
    await new Promise<void>((resolve) => httpServer.close(() => resolve()));
  });

  it("handles stateless HTTP messaging, 429 retry with fresh NIP-98 nonce, NIP-OA injection, and writer zero-read", async () => {
    const ownerSk = generateSecretKey();
    const agentSigner = SecretKeySigner.generate();
    const agentPk = await agentSigner.getPublicKey();
    const authTag = computeNipOaAuthTag(ownerSk, agentPk);

    const retries: number[] = [];
    const buzz = createBuzzClient({
      relay: relayUrl,
      signer: agentSigner,
      authTag: authTag.tag,
      hooks: {
        onRetry: (info) => retries.push(info.attempt),
      },
    });

    // Fail-fast when WS is idle (zero hidden sockets)
    expect(() => buzz.messages.subscribe({ channelId: CHANNEL_ID })).toThrow(BuzzNotConnectedError);
    await expect(buzz.presence.set("online")).rejects.toBeInstanceOf(BuzzNotConnectedError);

    // 429 retry re-signs NIP-98 nonce while keeping frozen inner event
    fail429Once = true;
    const sent = await buzz.messages.send({
      channelId: CHANNEL_ID,
      content: "hello from agent",
    });
    expect(sent.status).toBe("accepted");
    expect(retries).toEqual([1]);
    expect(sent.event.tags.some((t) => t[0] === "auth" && t[1] === authTag.ownerPubkey)).toBe(true);

    // Resending exact signed event yields duplicate receipt
    const dup = await buzz.raw.publishSigned(sent.event);
    expect(dup.status).toBe("duplicate");

    // Writer-compatible zero-read membership check via COUNT
    expect(await buzz.channels.isMember(CHANNEL_ID)).toBe(true);

    // NIP-11 capability gating blocks unsupported search_has
    await expect(buzz.messages.search({ query: "hello", has: ["code"] })).rejects.toBeInstanceOf(
      BuzzCapabilityError,
    );

    // Canvas CAS conflict maps cleanly to BuzzConflictError
    await expect(
      buzz.canvas.set(CHANNEL_ID, { content: "v2", expectedEventId: "0".repeat(64) }),
    ).rejects.toBeInstanceOf(BuzzConflictError);
  });

  it("never retries non-deduped moderation kinds on 503 and throws BuzzDeliveryUnknownError", async () => {
    const signer = SecretKeySigner.generate();
    const retries: number[] = [];
    const buzz = createBuzzClient({
      relay: relayUrl,
      signer,
      hooks: { onRetry: (i) => retries.push(i.attempt) },
    });

    fail503Count = 1;
    let caught: unknown;
    try {
      await buzz.moderation.ban("a".repeat(64), { reason: "test" });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(BuzzDeliveryUnknownError);
    expect((caught as BuzzDeliveryUnknownError).event.kind).toBe(KIND.MODERATION_BAN);
    expect(retries).toEqual([]); // MUST NOT retry non-deduped command!

    // Pre-flight aborted signal yields BuzzNotSentError (guaranteed not stored)
    const ac = new AbortController();
    ac.abort(new Error("cancelled"));
    await expect(
      buzz.messages.send({ channelId: CHANNEL_ID, content: "aborted", signal: ac.signal }),
    ).rejects.toBeInstanceOf(BuzzNotSentError);
  });

  it("refreshes expired NIP-FI assertion automatically on 401 evidence expired", async () => {
    const signer = SecretKeySigner.generate();
    requireFiToken = "fresh-jwt-2";
    let calls = 0;
    const buzz = createBuzzClient({
      relay: relayUrl,
      signer,
      federatedIdentity: {
        async getAssertion(_url, opts) {
          calls += 1;
          return opts?.forceRefresh ? "fresh-jwt-2" : "stale-jwt-1";
        },
      },
    });
    try {
      const receipt = await buzz.messages.send({ channelId: CHANNEL_ID, content: "with fi" });
      expect(receipt.status).toBe("accepted");
      expect(calls).toBe(2);
    } finally {
      requireFiToken = undefined;
    }
  });

  it("uploads/downloads Blossom media and blocks cross-origin media signing", async () => {
    const buzz = createBuzzClient({ relay: relayUrl, signer: SecretKeySigner.generate() });
    const bytes = new Uint8Array([1, 2, 3, 4, 5]);
    const blob = await buzz.media.upload({ data: bytes, mimeType: "application/octet-stream" });
    expect(blob.size).toBe(5);

    const downloaded = await buzz.media.download(blob.url);
    expect(Array.from(downloaded.data)).toEqual([1, 2, 3, 4, 5]);

    await expect(
      buzz.media.download(`https://evil.example.org/media/${blob.sha256}.bin`),
    ).rejects.toBeInstanceOf(BuzzValidationError);
  });

  it("round-trips NIP-AE encrypted memory and forbids tombstoning core", async () => {
    const ownerSigner = SecretKeySigner.generate();
    const agentSigner = SecretKeySigner.generate();
    const ownerPk = await ownerSigner.getPublicKey();
    const buzz = createBuzzClient({ relay: relayUrl, signer: agentSigner });

    await buzz.memory.set("notes/today", "ship buzz-sdk", { peerPubkey: ownerPk });
    const entry = await buzz.memory.get("notes/today", { peerPubkey: ownerPk });
    expect(entry?.value).toBe("ship buzz-sdk");
    expect(entry?.slug).toBe("mem/notes/today");

    await expect(buzz.memory.remove("core", { peerPubkey: ownerPk })).rejects.toBeInstanceOf(
      BuzzValidationError,
    );
    await buzz.memory.remove("notes/today", { peerPubkey: ownerPk });
    expect(await buzz.memory.get("notes/today", { peerPubkey: ownerPk })).toBeNull();
  });

  it("connects WebSocket with proactive NIP-42, streams messages via AsyncIterable, and supports presence", async () => {
    const signer = SecretKeySigner.generate();
    await using live = await connectBuzzClient({
      relay: relayUrl,
      signer,
      WebSocket: WebSocket as unknown as typeof globalThis.WebSocket,
    });
    expect(live.wsState).toBe("connected");

    const presenceReceipt = await live.presence.set("online");
    expect(presenceReceipt.status).toBe("accepted");

    await using sub = live.messages.subscribe({ channelId: CHANNEL_ID });
    await sub.ready;
    const received: string[] = [];
    for await (const msg of sub) {
      received.push(msg.content);
      if (received.length >= 1) break;
    }
    expect(received.length).toBeGreaterThanOrEqual(1);
  });

  it("separates OperatorClient cleanly on deployment root", async () => {
    const op = createOperatorClient({
      endpoint: relayUrl,
      signer: SecretKeySigner.generate(),
    });
    const res = (await op.communities.listOwned()) as { communities: string[] };
    expect(res.communities).toEqual(["community.example.org"]);
  });

  it("supports Buzz Desktop loopback RPC and refuses fallback when inherited token is unbound", async () => {
    const sk = generateSecretKey();
    const pk = getPublicKey(sk);
    const providerServer = createServer(async (req, res) => {
      const body = await readBody(req);
      const rpc = JSON.parse(body.toString("utf8")) as {
        id: string;
        method: string;
        params: string[];
      };
      let result = "";
      if (rpc.method === "describe") {
        result = JSON.stringify({
          instance: "buzz-test",
          pubkey: pk,
          role: "agent",
          relays: ["wss://bound.example.org/"],
          methods: ["get_public_key", "sign_event", "describe", "auth_tag", "federated_identity"],
        });
      } else if (rpc.method === "get_public_key") {
        result = pk;
      } else if (rpc.method === "sign_event") {
        const tpl = JSON.parse(rpc.params[0] ?? "{}") as {
          kind: number;
          tags: string[][];
          content: string;
          created_at: number;
        };
        result = JSON.stringify(signEventWithSecretKey(tpl, sk, tpl.created_at));
      } else if (rpc.method === "auth_tag" || rpc.method === "federated_identity") {
        result = "";
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: rpc.id, result }));
    });
    await new Promise<void>((resolve) => providerServer.listen(0, "127.0.0.1", () => resolve()));
    const addr = providerServer.address() as AddressInfo;
    const providerUrl = `http://127.0.0.1:${addr.port}/rpc`;

    try {
      const desktopSigner = new DesktopProviderSigner({ url: providerUrl, token: "tok" });
      expect(await desktopSigner.getPublicKey()).toBe(pk);

      const resolved = await resolveLocalCredentials({
        relay: "https://bound.example.org",
        env: {
          BUZZ_CREDENTIAL_PROVIDER: JSON.stringify({ url: providerUrl, token: "tok" }),
        },
        skipSameUserCheck: true,
      });
      expect(await resolved.signer.getPublicKey()).toBe(pk);

      // Unbound relay MUST fail — never fall through to paired human token!
      await expect(
        resolveLocalCredentials({
          relay: "https://other.example.org",
          env: {
            BUZZ_CREDENTIAL_PROVIDER: JSON.stringify({ url: providerUrl, token: "tok" }),
          },
          skipSameUserCheck: true,
        }),
      ).rejects.toBeInstanceOf(BuzzAuthError);
    } finally {
      await new Promise<void>((resolve) => providerServer.close(() => resolve()));
    }
  });
});
