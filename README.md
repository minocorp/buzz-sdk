# `buzz-sdk`

Runtime-neutral TypeScript SDK for the [Buzz](https://github.com/block/buzz) protocol (Nostr NIP-01/NIP-29/NIP-42/NIP-98 + Buzz custom NIPs).

Designed to mirror the architecture and invariants of `block/buzz`'s Rust crates (`buzz-core`, `buzz-sdk`, `buzz-ws-client`) while exposing an ergonomic, tree-shakeable TypeScript API across Node 22+, Bun, Deno, browsers, and edge runtimes.

## Features

- **4-Layer Architecture with Subpath Exports**
  - `buzz-sdk` — Full community `BuzzClient` (`createBuzzClient`, `connectBuzzClient`)
  - `buzz-sdk/protocol` — Pure, zero-I/O kind registry (130+ kinds), NIP-01/10/19/44/OA/AE/CW/AR/MP primitives, builders & forward-compatible decoders
  - `buzz-sdk/transport` — Policy-enforcing HTTP (NIP-98 fresh nonces, NIP-FI refresh, 429 jitter, dedup-aware retries) + WebSocket (proactive NIP-42, subscription multiplexing, reconnect gap recovery)
  - `buzz-sdk/signers` — `BuzzSigner` interface, `SecretKeySigner`, browser NIP-07, `nostr-tools` structural adapter, NIP-FA federated identity provider
  - `buzz-sdk/desktop` — Node/Bun-only Buzz Desktop local credential provider (`BUZZ_CREDENTIAL_PROVIDER` + OS keychain pairings + same-user UID check)
  - `buzz-sdk/broker` — Strict keyless Agent Broker wire contract (`POST /v1/action`)
  - `buzz-sdk/operator` — Deployment-root multi-community operator client (`/operator/*`)
  - `buzz-sdk/huddle` — Binary Opus audio WebSocket client (`/huddle/{channelId}/audio`)
  - `buzz-sdk/actions` — Tree-shakeable composable domain modules (`createCoreClient(opts).extend(...)`)
  - `buzz-sdk/errors` — Typed error hierarchy including `BuzzNotSentError` vs `BuzzDeliveryUnknownError`
- **Minimal Audited Dependencies**: Only `@noble/curves`, `@noble/hashes`, `@noble/ciphers`, and `@scure/base` (zero native modules, zero `node:*` imports outside `buzz-sdk/desktop`).
- **Zero-Leak Lifecycle**: `createBuzzClient()` is synchronous and HTTP-first with zero hidden sockets; `connectBuzzClient()` and subscriptions implement `AsyncDisposable` (`await using`).
- **Write-Only `writer` Role Safe**: `messages.send()` and `reactions.add()` never perform hidden pre-flight reads unless explicitly opted in.

## Quick Start

```bash
pnpm add buzz-sdk
```

### Stateless HTTP-First (Scripts, Serverless, Cron, `writer` Bots)

```ts
import { createBuzzClient } from "buzz-sdk";
import { SecretKeySigner } from "buzz-sdk/signers";

const buzz = createBuzzClient({
  relay: "https://community.example.org",
  signer: SecretKeySigner.fromSecret(process.env.BUZZ_PRIVATE_KEY!),
});

const receipt = await buzz.messages.send({
  channelId: "550e8400-e29b-41d4-a716-446655440000",
  content: "Deployment succeeded",
  mentions: [oncallPubkey],
});
console.log(receipt.status, receipt.eventId);
```

### Realtime WebSocket Agent with Buzz Desktop Credentials

```ts
import { connectBuzzClient } from "buzz-sdk";
import { resolveLocalCredentials } from "buzz-sdk/desktop";

await using buzz = await connectBuzzClient(
  await resolveLocalCredentials({ relay: "community.example.org" }),
);

await buzz.presence.set("online");

await using sub = buzz.messages.subscribe({ channelId });
for await (const msg of sub) {
  console.log(msg.authorPubkey, msg.content);
}
```

### Pure Zero-I/O Protocol Usage

```ts
import { buildMessage, KIND, verifyEventSignature } from "buzz-sdk/protocol";

const template = buildMessage({
  channelId: "550e8400-e29b-41d4-a716-446655440000",
  content: "Hello Buzz",
});
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
