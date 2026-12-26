import {
  buildModerationBan,
  buildModerationResolveReport,
  buildModerationTimeout,
  buildModerationUnban,
  buildModerationUntimeout,
} from "../protocol/builders/domain.js";
import type { EventIdInput, PubkeyInput, PublishReceipt } from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

/**
 * Community moderation actions.
 * Write commands (`9040–9044`) execute outside event-ID deduplication, so the transport
 * automatically disables blind retries and surfaces `BuzzDeliveryUnknownError` on ambiguous failures.
 */
export interface ModerationActions {
  reports(options?: {
    readonly status?: string;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<readonly Record<string, unknown>[]>;
  audit(options?: {
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<readonly Record<string, unknown>[]>;
  restricted(options?: {
    readonly signal?: AbortSignal;
  }): Promise<readonly Record<string, unknown>[]>;
  ban(
    targetPubkey: PubkeyInput,
    options?: { readonly reason?: string; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  unban(
    targetPubkey: PubkeyInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  timeout(options: {
    readonly targetPubkey: PubkeyInput;
    readonly durationSeconds: number;
    readonly reason?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  untimeout(
    targetPubkey: PubkeyInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  resolveReport(options: {
    readonly reportId: EventIdInput;
    readonly resolution: "resolved" | "dismissed";
    readonly note?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
}

export function createModerationActions(transport: BuzzTransport): ModerationActions {
  return {
    reports(options) {
      return transport.http.requestJson<readonly Record<string, unknown>[]>({
        method: "GET",
        path: "/moderation/reports",
        query: {
          ...(options?.status !== undefined ? { status: options.status } : {}),
          ...(options?.limit !== undefined ? { limit: options.limit } : {}),
        },
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    audit(options) {
      return transport.http.requestJson<readonly Record<string, unknown>[]>({
        method: "GET",
        path: "/moderation/audit",
        ...(options?.limit !== undefined ? { query: { limit: options.limit } } : {}),
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    restricted(options) {
      return transport.http.requestJson<readonly Record<string, unknown>[]>({
        method: "GET",
        path: "/moderation/restricted",
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    ban(targetPubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildModerationBan(targetPubkey, options?.reason),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    unban(targetPubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildModerationUnban(targetPubkey),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    timeout(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildModerationTimeout(options),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    untimeout(targetPubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildModerationUntimeout(targetPubkey),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    resolveReport(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildModerationResolveReport(options),
        options.signal ? { signal: options.signal } : undefined,
      );
    },
  };
}

export function moderationActions(transport: BuzzTransport): {
  readonly moderation: ModerationActions;
} {
  return { moderation: createModerationActions(transport) };
}
