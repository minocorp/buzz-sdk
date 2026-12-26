import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  BROKER_ACTION_PATH,
  BROKER_PROTOCOL_VERSION,
  BROKER_REQUEST_TYPE,
  BROKER_RESULT_TYPE,
  createBrokerClient,
  parseBrokerRequestJson,
  prepareBrokerRequest,
} from "../src/broker/index.js";
import { BuzzConflictError, BuzzValidationError } from "../src/errors.js";
import { generateSecretKey, getPublicKey } from "../src/protocol/crypto.js";

const CHANNEL = "3580ca9b-47b4-4af9-b22a-1068778f26c6";

describe("Strict Agent Broker contract (buzz-sdk/broker)", () => {
  let serverUrl = "";
  let server: ReturnType<typeof createServer>;
  const seenRequests = new Map<string, string>();

  beforeAll(async () => {
    server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        if (req.url !== BROKER_ACTION_PATH || req.headers.authorization !== "Bearer secret-token") {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        const prepared = parseBrokerRequestJson(body);
        const prior = seenRequests.get(prepared.envelope.requestId);
        if (prior !== undefined && prior !== body) {
          res.writeHead(409, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "request_id_conflict" }));
          return;
        }
        seenRequests.set(prepared.envelope.requestId, body);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            type: BROKER_RESULT_TYPE,
            protocolVersion: BROKER_PROTOCOL_VERSION,
            requestId: prepared.envelope.requestId,
            replayed: prior !== undefined,
            ok: true,
            outcome: { accepted: true },
          }),
        );
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as AddressInfo;
    serverUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it("canonicalizes identities and rejects nulls, unknown fields, and off-curve pubkeys", () => {
    const validPk = getPublicKey(generateSecretKey());
    const prepared = prepareBrokerRequest({
      requestId: "req-1",
      action: "message.post",
      args: {
        channelId: CHANNEL.toUpperCase(),
        content: "hello",
        mentions: [validPk.toUpperCase()],
      },
    });
    expect(prepared.envelope.args.channelId).toBe(CHANNEL);
    expect(prepared.envelope.args.mentions).toEqual([validPk]);

    // Explicit null must be rejected
    expect(() =>
      parseBrokerRequestJson(
        JSON.stringify({
          type: BROKER_REQUEST_TYPE,
          protocolVersion: 1,
          requestId: "req-null",
          actionVersion: 1,
          action: "profile.set",
          args: { displayName: null },
        }),
      ),
    ).toThrow(BuzzValidationError);

    // Unknown field must be rejected
    expect(() =>
      parseBrokerRequestJson(
        JSON.stringify({
          type: BROKER_REQUEST_TYPE,
          protocolVersion: 1,
          requestId: "req-extra",
          actionVersion: 1,
          action: "profile.set",
          args: { extra: "nope" },
        }),
      ),
    ).toThrow(BuzzValidationError);

    // Whitespace in requestId must be rejected
    expect(() =>
      prepareBrokerRequest({
        requestId: "bad id",
        action: "storage.address",
        args: { slug: "core" },
      }),
    ).toThrow(BuzzValidationError);

    // Off-curve 64-hex (all f's > field prime P) must be rejected
    expect(() =>
      prepareBrokerRequest({
        requestId: "req-bad-pk",
        action: "agents.delete",
        args: { target: "f".repeat(64) },
      }),
    ).toThrow(BuzzValidationError);
  });

  it("executes prepared requests, replays idempotently, and surfaces 409 conflict", async () => {
    const client = createBrokerClient({ baseUrl: serverUrl, credential: "secret-token" });
    const req1 = prepareBrokerRequest({
      requestId: "idem-1",
      action: "storage.address",
      args: { slug: "mem/state" },
    });
    const res1 = await client.execute(req1);
    expect(res1.ok).toBe(true);
    expect(res1.replayed).toBe(false);

    const res2 = await client.execute(req1);
    expect(res2.replayed).toBe(true);

    const conflicting = prepareBrokerRequest({
      requestId: "idem-1",
      action: "storage.address",
      args: { slug: "core" },
    });
    await expect(client.execute(conflicting)).rejects.toBeInstanceOf(BuzzConflictError);
  });
});
