import { BuzzAuthError, BuzzTransportError } from "../errors.js";
import { buildNip42AuthEvent } from "../protocol/builders/domain.js";
import { normalizeChannelId } from "../protocol/crypto.js";
import { parseNipOaAuthTag } from "../protocol/nip-oa.js";
import type { ChannelId, ChannelIdInput } from "../protocol/types.js";
import type { AuthTagInput, BuzzSigner, FederatedIdentityProvider } from "../signers/types.js";
import { parseCommunityUrls } from "../transport/relay-url.js";

export interface HuddleAudioConnectOptions {
  readonly relay: string;
  readonly channelId: ChannelIdInput;
  readonly signer: BuzzSigner;
  readonly authTag?: AuthTagInput;
  readonly federatedIdentity?: FederatedIdentityProvider;
  readonly WebSocket?: typeof globalThis.WebSocket;
  readonly authTimeoutMs?: number;
  readonly signal?: AbortSignal;
}

export interface HuddleAudioSession extends AsyncDisposable {
  readonly channelId: ChannelId;
  readonly url: string;
  sendFrame(opusFrame: Uint8Array): void;
  onFrame(listener: (frame: Uint8Array) => void): () => void;
  onClose(listener: (code: number, reason: string) => void): () => void;
  close(): Promise<void>;
}

/**
 * Connect to a Buzz Huddle binary Opus audio relay at `/huddle/{channelId}/audio`
 * with NIP-42 authentication. Separated from `BuzzClient` to keep binary voice isolated.
 */
export async function connectHuddleAudio(
  options: HuddleAudioConnectOptions,
): Promise<HuddleAudioSession> {
  const urls = parseCommunityUrls(options.relay);
  const channelId = normalizeChannelId(options.channelId);
  const audioUrl = `${urls.wsUrl}/huddle/${channelId}/audio`;
  const authTag =
    options.authTag !== undefined
      ? parseNipOaAuthTag(options.authTag, { allowShorthand: true })
      : undefined;

  const WsCtor = options.WebSocket ?? globalThis.WebSocket;
  if (!WsCtor) {
    throw new BuzzTransportError("WebSocket constructor is not available in this runtime", {
      retryable: false,
    });
  }

  const extraHeaders: Record<string, string> = {};
  if (options.federatedIdentity !== undefined) {
    const assertion = await options.federatedIdentity.getAssertion(
      urls.httpBaseUrl,
      options.signal ? { signal: options.signal } : undefined,
    );
    if (assertion) extraHeaders["Nostr-Federated-Identity"] = `Bearer ${assertion}`;
  }

  const ws =
    Object.keys(extraHeaders).length > 0
      ? new (
          WsCtor as unknown as new (
            url: string,
            opts?: { headers?: Record<string, string> },
          ) => WebSocket
        )(audioUrl, { headers: extraHeaders })
      : new WsCtor(audioUrl);
  ws.binaryType = "arraybuffer";

  const frameListeners = new Set<(frame: Uint8Array) => void>();
  const closeListeners = new Set<(code: number, reason: string) => void>();

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    let authEventId: string | undefined;
    const timeoutMs = options.authTimeoutMs ?? 20_000;

    const finish = (err?: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err !== undefined) {
        try {
          ws.close();
        } catch {
          // ignore
        }
        reject(err);
      } else {
        resolve();
      }
    };

    const timer = setTimeout(() => {
      finish(new BuzzAuthError(`Huddle audio NIP-42 auth timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    ws.addEventListener("message", async (ev) => {
      if (!settled && typeof ev.data === "string") {
        let parsed: unknown;
        try {
          parsed = JSON.parse(ev.data);
        } catch {
          return;
        }
        if (!Array.isArray(parsed)) return;
        if (parsed[0] === "AUTH" && typeof parsed[1] === "string") {
          const signed = await options.signer.signEvent(
            buildNip42AuthEvent({
              relayUrl: audioUrl,
              challenge: parsed[1],
              ...(authTag !== undefined ? { authTag: authTag.tag } : {}),
            }),
          );
          if (settled) return;
          authEventId = signed.id;
          ws.send(JSON.stringify(["AUTH", signed]));
        } else if (parsed[0] === "OK" && authEventId !== undefined && parsed[1] === authEventId) {
          if (parsed[2] === true) finish();
          else
            finish(
              new BuzzAuthError(typeof parsed[3] === "string" ? parsed[3] : "Huddle auth rejected"),
            );
        }
        return;
      }

      if (settled) {
        if (ev.data instanceof ArrayBuffer) {
          const frame = new Uint8Array(ev.data);
          for (const fn of frameListeners) fn(frame);
        } else if (ArrayBuffer.isView(ev.data)) {
          const frame = new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength);
          for (const fn of frameListeners) fn(frame);
        }
      }
    });

    ws.addEventListener("error", () => {
      if (!settled) finish(new BuzzTransportError(`Failed to connect huddle audio at ${audioUrl}`));
    });

    ws.addEventListener("close", (ev) => {
      if (!settled) {
        finish(new BuzzTransportError(`Huddle audio socket closed during auth (${ev.code})`));
      } else {
        for (const fn of closeListeners) fn(ev.code, ev.reason);
      }
    });
  });

  const close = async (): Promise<void> => {
    try {
      ws.close();
    } catch {
      // ignore
    }
  };

  return {
    channelId,
    url: audioUrl,
    sendFrame(opusFrame: Uint8Array): void {
      ws.send(opusFrame);
    },
    onFrame(listener: (frame: Uint8Array) => void): () => void {
      frameListeners.add(listener);
      return () => frameListeners.delete(listener);
    },
    onClose(listener: (code: number, reason: string) => void): () => void {
      closeListeners.add(listener);
      return () => closeListeners.delete(listener);
    },
    close,
    async [Symbol.asyncDispose](): Promise<void> {
      await close();
    },
  };
}
