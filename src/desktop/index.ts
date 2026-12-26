import { execFile } from "node:child_process";
import { readdir, readFile, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { BuzzAuthError, BuzzValidationError } from "../errors.js";
import { normalizePubkey, normalizeSha256, randomUuid } from "../protocol/crypto.js";
import { parseNipOaAuthTag } from "../protocol/nip-oa.js";
import type {
  NostrEvent,
  PubkeyHex,
  PubkeyInput,
  Sha256Hex,
  UnsignedEvent,
} from "../protocol/types.js";
import { createNipFaProvider } from "../signers/adapters.js";
import { SecretKeySigner } from "../signers/secret-key.js";
import type {
  AuthTagInput,
  BuzzSigner,
  FederatedIdentityProvider,
  Nip44Cipher,
  ResolvedCredentials,
} from "../signers/types.js";

const execFileAsync = promisify(execFile);

export const DESKTOP_PROVIDER_PROTOCOL_VERSION = "1";
const MAX_PROVIDER_RESPONSE_BYTES = 12_352 * 1024;
const SAME_USER_TIMEOUT_MS = 1_000;

export interface DesktopProviderDescribe {
  readonly instance: string;
  readonly pubkey: PubkeyHex;
  readonly role: "agent" | "owner" | (string & {});
  readonly owner_pubkey?: PubkeyHex;
  readonly relays: readonly string[];
  readonly methods: readonly string[];
}

interface RpcEnvelope {
  readonly id: string;
  readonly result?: string;
  readonly error?: string;
  readonly message?: string;
  readonly retry_after?: number;
}

/** Normalize a relay URL into canonical `ws://` or `wss://` form per `docs/local-credential-provider.md`. */
export function normalizeBoundRelayUrl(raw: string): string {
  const trimmed = raw.trim();
  const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch (err) {
    throw new BuzzValidationError(`Invalid relay URL: ${raw}`, { field: "relay", cause: err });
  }
  if (parsed.protocol === "http:") parsed.protocol = "ws:";
  else if (parsed.protocol === "https:") parsed.protocol = "wss:";
  else if (parsed.protocol !== "ws:" && parsed.protocol !== "wss:") {
    throw new BuzzValidationError(`Unsupported relay protocol: ${parsed.protocol}`, {
      field: "relay",
    });
  }
  if (parsed.pathname === "") parsed.pathname = "/";
  return parsed.toString();
}

/** Validate a loopback provider URL (`http://127.0.0.1:<port>/...`, no userinfo). */
function validateLoopbackProviderUrl(rawUrl: string): URL {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch (err) {
    throw new BuzzAuthError(`Invalid Buzz credential provider URL: ${rawUrl}`, { cause: err });
  }
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.username || url.password) {
    throw new BuzzAuthError(`Refusing non-loopback or credentialed provider URL: ${rawUrl}`);
  }
  const port = Number.parseInt(url.port, 10);
  if (!Number.isInteger(port) || port <= 0 || port > 65_535) {
    throw new BuzzAuthError(`Credential provider URL missing valid port: ${rawUrl}`);
  }
  return url;
}

/**
 * Confirm that a process owned by the current numeric UID holds the listening TCP socket
 * on `127.0.0.1:<port>` (macOS `lsof` / Linux `/proc/net/tcp`), bounded to 1s.
 */
async function confirmSameUserPort(port: number): Promise<boolean> {
  const uid = process.getuid?.();
  if (uid === undefined) return false;

  if (process.platform === "darwin") {
    try {
      const { stdout } = await execFileAsync(
        "lsof",
        ["-nP", "-a", `-u${uid}`, `-iTCP:${port}`, "-sTCP:LISTEN", "-t"],
        { timeout: SAME_USER_TIMEOUT_MS },
      );
      return stdout.trim().length > 0;
    } catch {
      return false;
    }
  }

  if (process.platform === "linux") {
    try {
      const content = await readFile("/proc/net/tcp", "utf8");
      const targetHex = `0100007F:${port.toString(16).toUpperCase().padStart(4, "0")}`;
      for (const line of content.split("\n").slice(1)) {
        const cols = line.trim().split(/\s+/);
        if (cols[1] === targetHex && cols[3] === "0A" && cols[7] === String(uid)) {
          return true;
        }
      }
      return false;
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Signer + FederatedIdentityProvider backed by a running Buzz Desktop local credential provider.
 * Private keys and sign-in sessions never leave Buzz Desktop.
 */
export class DesktopProviderSigner implements BuzzSigner, FederatedIdentityProvider {
  readonly #url: string;
  readonly #token: string;
  readonly #fetch: typeof globalThis.fetch;
  readonly #assertionCache: Map<string, { readonly token: string; readonly expiresAt: number }> =
    new Map();
  readonly nip44: Nip44Cipher;

  constructor(options: {
    readonly url: string;
    readonly token: string;
    readonly fetch?: typeof globalThis.fetch;
  }) {
    validateLoopbackProviderUrl(options.url);
    this.#url = options.url;
    this.#token = options.token;
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.nip44 = {
      encrypt: async (peerPubkey: PubkeyInput, plaintext: string): Promise<string> =>
        this.#rpc("nip44_encrypt", [normalizePubkey(peerPubkey, "peerPubkey"), plaintext]),
      decrypt: async (peerPubkey: PubkeyInput, ciphertext: string): Promise<string> =>
        this.#rpc("nip44_decrypt", [normalizePubkey(peerPubkey, "peerPubkey"), ciphertext]),
    };
  }

  async #rpc(method: string, params: readonly string[], signal?: AbortSignal): Promise<string> {
    const id = randomUuid();
    const res = await this.#fetch(this.#url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.#token}`,
        "Buzz-Credential-Provider": DESKTOP_PROVIDER_PROTOCOL_VERSION,
      },
      body: JSON.stringify({ id, method, params }),
      ...(signal !== undefined ? { signal } : {}),
    });
    const text = await res.text();
    if (text.length > MAX_PROVIDER_RESPONSE_BYTES) {
      throw new BuzzAuthError("Buzz Desktop provider response exceeded maximum size limit");
    }
    if (!res.ok) {
      throw new BuzzAuthError(`Buzz Desktop provider HTTP ${res.status}: ${text}`, {
        status: res.status,
      });
    }
    const envelope = JSON.parse(text) as RpcEnvelope;
    if (envelope.id !== id) {
      throw new BuzzAuthError("Buzz Desktop provider returned mismatched RPC id");
    }
    if (envelope.error) {
      throw new BuzzAuthError(
        `Buzz Desktop provider error (${envelope.error}): ${envelope.message ?? envelope.error}`,
      );
    }
    return envelope.result ?? "";
  }

  async describe(signal?: AbortSignal): Promise<DesktopProviderDescribe> {
    const raw = await this.#rpc("describe", [], signal);
    const parsed = JSON.parse(raw) as DesktopProviderDescribe;
    return {
      ...parsed,
      pubkey: normalizePubkey(parsed.pubkey),
      ...(parsed.owner_pubkey !== undefined
        ? { owner_pubkey: normalizePubkey(parsed.owner_pubkey) }
        : {}),
    };
  }

  async getPublicKey(): Promise<PubkeyHex> {
    return normalizePubkey(await this.#rpc("get_public_key", []));
  }

  async signEvent(template: UnsignedEvent): Promise<NostrEvent> {
    const unsigned = {
      kind: template.kind,
      created_at: template.created_at ?? Math.floor(Date.now() / 1000),
      tags: template.tags.map((t) => [...t]),
      content: template.content,
    };
    const signedJson = await this.#rpc("sign_event", [JSON.stringify(unsigned)]);
    return JSON.parse(signedJson) as NostrEvent;
  }

  async deriveEngramDTag(peerPubkey: PubkeyInput, slug: string): Promise<Sha256Hex> {
    const raw = await this.#rpc("engram_d_tag", [normalizePubkey(peerPubkey, "peerPubkey"), slug]);
    return normalizeSha256(raw, "engram_d_tag");
  }

  async getAuthTag(): Promise<AuthTagInput | undefined> {
    const raw = await this.#rpc("auth_tag", []);
    if (!raw || raw.trim().length === 0) return undefined;
    return parseNipOaAuthTag(raw).tag;
  }

  async getAssertion(
    relayUrl: string,
    options?: { readonly forceRefresh?: boolean; readonly signal?: AbortSignal },
  ): Promise<string | null> {
    const bound = normalizeBoundRelayUrl(relayUrl);
    const now = Math.floor(Date.now() / 1000);
    if (!options?.forceRefresh) {
      const cached = this.#assertionCache.get(bound);
      if (cached !== undefined && cached.expiresAt - 30 > now) {
        return cached.token;
      }
    }
    const token = await this.#rpc("federated_identity", [bound], options?.signal);
    if (!token) return null;
    this.#assertionCache.set(bound, { token, expiresAt: now + 240 });
    return token;
  }
}

interface PairedEntry {
  readonly token: string;
  readonly relays?: readonly string[];
}

async function readKeychainPairings(): Promise<Record<string, PairedEntry>> {
  if (process.platform === "darwin") {
    try {
      const { stdout } = await execFileAsync(
        "security",
        ["find-generic-password", "-s", "buzz-cli", "-a", "desktop-pairings", "-w"],
        { timeout: 2_000 },
      );
      const parsed = JSON.parse(stdout.trim()) as Record<string, PairedEntry>;
      return typeof parsed === "object" && parsed !== null ? parsed : {};
    } catch {
      return {};
    }
  }
  if (process.platform === "linux") {
    try {
      const { stdout } = await execFileAsync(
        "secret-tool",
        ["lookup", "service", "buzz-cli", "account", "desktop-pairings"],
        { timeout: 2_000 },
      );
      const parsed = JSON.parse(stdout.trim()) as Record<string, PairedEntry>;
      return typeof parsed === "object" && parsed !== null ? parsed : {};
    } catch {
      return {};
    }
  }
  return {};
}

async function discoverAdvertisedProviders(): Promise<
  readonly Readonly<{ instance: string; url: string }>[]
> {
  const dir = join(homedir(), ".buzz-foundation", "credential-providers");
  const uid = process.getuid?.();
  try {
    const dirStat = await stat(dir);
    if (uid !== undefined && dirStat.uid !== uid) return [];
    if ((dirStat.mode & 0o077) !== 0) return [];
    const files = await readdir(dir);
    const results: { instance: string; url: string }[] = [];
    for (const file of files) {
      if (!file.endsWith(".json")) continue;
      const fullPath = join(dir, file);
      const fileStat = await stat(fullPath);
      if (uid !== undefined && fileStat.uid !== uid) continue;
      if ((fileStat.mode & 0o077) !== 0) continue;
      const parsed = JSON.parse(await readFile(fullPath, "utf8")) as {
        instance?: unknown;
        url?: unknown;
      };
      if (typeof parsed.instance === "string" && typeof parsed.url === "string") {
        results.push({ instance: parsed.instance, url: parsed.url });
      }
    }
    return results;
  } catch {
    return [];
  }
}

export interface ResolveLocalCredentialsOptions {
  readonly relay?: string;
  readonly privateKey?: string;
  readonly authTag?: string;
  readonly federatedIdentityToken?: string;
  readonly federatedIdentityAdapter?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fetch?: typeof globalThis.fetch;
  readonly skipSameUserCheck?: boolean;
}

/**
 * Walk the `buzz-cli` credential chain in exact specification order:
 * 1. Explicit `privateKey` / `BUZZ_PRIVATE_KEY` (+ optional `BUZZ_AUTH_TAG` & NIP-FA env vars)
 * 2. Inherited `BUZZ_CREDENTIAL_PROVIDER` (agent token — NEVER falls back to paired human token!)
 * 3. Paired Buzz Desktop provider via OS keychain + `~/.buzz-foundation/credential-providers/*.json`
 */
export async function resolveLocalCredentials(
  options: ResolveLocalCredentialsOptions = {},
): Promise<ResolvedCredentials> {
  const env = options.env ?? process.env;
  const privateKey = options.privateKey ?? env.BUZZ_PRIVATE_KEY;
  const rawRelay = options.relay ?? env.BUZZ_RELAY_URL;

  // Link 1: explicit private key
  if (privateKey !== undefined && privateKey.trim().length > 0) {
    const relay = rawRelay ?? "http://localhost:3000";
    const signer = SecretKeySigner.fromSecret(privateKey);
    const pubkey = await signer.getPublicKey();
    const rawAuthTag = options.authTag ?? env.BUZZ_AUTH_TAG;
    const authTag =
      rawAuthTag !== undefined && rawAuthTag.trim().length > 0
        ? parseNipOaAuthTag(rawAuthTag, { allowShorthand: true }).tag
        : undefined;
    if (authTag !== undefined && authTag[1] === pubkey) {
      throw new BuzzAuthError("BUZZ_AUTH_TAG owner cannot match agent pubkey");
    }

    const fiToken = options.federatedIdentityToken ?? env.BUZZ_FEDERATED_IDENTITY_TOKEN;
    const fiAdapter = options.federatedIdentityAdapter ?? env.BUZZ_FEDERATED_IDENTITY_ADAPTER;
    if ((fiToken && !fiAdapter) || (!fiToken && fiAdapter)) {
      throw new BuzzAuthError(
        "BUZZ_FEDERATED_IDENTITY_TOKEN and BUZZ_FEDERATED_IDENTITY_ADAPTER must both be set",
      );
    }
    const federatedIdentity =
      fiToken && fiAdapter
        ? createNipFaProvider({
            adapterUrl: fiAdapter,
            sessionToken: fiToken,
            signer,
            ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
          })
        : undefined;

    return {
      relay,
      signer,
      ...(authTag !== undefined ? { authTag } : {}),
      ...(federatedIdentity !== undefined ? { federatedIdentity } : {}),
    };
  }

  // Link 2: inherited agent credential provider (NO fallback to paired token!)
  const inheritedRaw = env.BUZZ_CREDENTIAL_PROVIDER;
  if (inheritedRaw !== undefined && inheritedRaw.trim().length > 0) {
    let parsed: { url?: unknown; token?: unknown };
    try {
      parsed = JSON.parse(inheritedRaw) as { url?: unknown; token?: unknown };
    } catch (err) {
      throw new BuzzAuthError("Malformed BUZZ_CREDENTIAL_PROVIDER JSON", { cause: err });
    }
    if (typeof parsed.url !== "string" || typeof parsed.token !== "string") {
      throw new BuzzAuthError("BUZZ_CREDENTIAL_PROVIDER must contain string url and token");
    }
    const providerUrl = validateLoopbackProviderUrl(parsed.url);
    if (!options.skipSameUserCheck) {
      const ok = await confirmSameUserPort(Number.parseInt(providerUrl.port, 10));
      if (!ok) {
        throw new BuzzAuthError("Refusing BUZZ_CREDENTIAL_PROVIDER: port owner UID mismatch");
      }
    }
    const signer = new DesktopProviderSigner({
      url: parsed.url,
      token: parsed.token,
      ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    });
    const desc = await signer.describe();
    const relay = rawRelay ?? desc.relays[0];
    if (!relay) {
      throw new BuzzAuthError("Inherited Buzz credential provider has no bound relays");
    }
    const boundTarget = normalizeBoundRelayUrl(relay);
    if (!desc.relays.some((r) => normalizeBoundRelayUrl(r) === boundTarget)) {
      throw new BuzzAuthError(`Inherited Buzz credential provider is not bound to relay ${relay}`);
    }
    const authTag = await signer.getAuthTag();
    return {
      relay,
      signer,
      ...(authTag !== undefined ? { authTag } : {}),
      federatedIdentity: signer,
    };
  }

  // Link 3: paired desktop credential provider
  const [pairings, ads] = await Promise.all([
    readKeychainPairings(),
    discoverAdvertisedProviders(),
  ]);
  for (const ad of ads) {
    const pairing = pairings[ad.instance];
    if (!pairing?.token) continue;
    let providerUrl: URL;
    try {
      providerUrl = validateLoopbackProviderUrl(ad.url);
    } catch {
      continue;
    }
    if (!options.skipSameUserCheck) {
      const ok = await confirmSameUserPort(Number.parseInt(providerUrl.port, 10));
      if (!ok) continue;
    }
    const signer = new DesktopProviderSigner({
      url: ad.url,
      token: pairing.token,
      ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
    });
    let desc: DesktopProviderDescribe;
    try {
      desc = await signer.describe();
    } catch {
      continue;
    }
    if (rawRelay !== undefined) {
      const target = normalizeBoundRelayUrl(rawRelay);
      if (!desc.relays.some((r) => normalizeBoundRelayUrl(r) === target)) {
        continue;
      }
      const authTag = await signer.getAuthTag();
      return {
        relay: rawRelay,
        signer,
        ...(authTag !== undefined ? { authTag } : {}),
        federatedIdentity: signer,
      };
    }
    if (desc.relays.length === 1 && desc.relays[0] !== undefined) {
      const authTag = await signer.getAuthTag();
      return {
        relay: desc.relays[0],
        signer,
        ...(authTag !== undefined ? { authTag } : {}),
        federatedIdentity: signer,
      };
    }
  }

  throw new BuzzAuthError(
    `No Buzz credentials available${rawRelay ? ` for ${rawRelay}` : ""}: pass a signer, set BUZZ_PRIVATE_KEY, or pair with Buzz Desktop`,
  );
}
