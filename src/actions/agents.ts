import {
  buildAgentObserverFrame,
  buildAgentRoleGrant,
  buildAgentTurnMetric,
  buildArchiveIdentityRequest,
  buildPersona,
  buildUnarchiveIdentityRequest,
} from "../protocol/builders/domain.js";
import { KIND } from "../protocol/kinds.js";
import { computeNipOaAuthTag, verifyNipOaAuthTag, type ParsedAuthTag } from "../protocol/nip-oa.js";
import type {
  ChannelIdInput,
  NostrEvent,
  PubkeyHex,
  PubkeyInput,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface AgentsActions {
  archive(
    targetPubkey: PubkeyInput,
    options?: { readonly reason?: string; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  unarchive(
    targetPubkey: PubkeyInput,
    options?: { readonly reason?: string; readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  archived(options?: { readonly signal?: AbortSignal }): Promise<PubkeyHex[]>;
  grantRole(options: {
    readonly agentPubkey: PubkeyInput;
    readonly role: string;
    readonly groupId: ChannelIdInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  revokeRole(options: {
    readonly agentPubkey: PubkeyInput;
    readonly role: string;
    readonly groupId: ChannelIdInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  publishPersona(options: {
    readonly slug: string;
    readonly definition: Readonly<Record<string, unknown>>;
    readonly shared?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  listPersonas(options?: {
    readonly authorPubkey?: PubkeyInput;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<NostrEvent[]>;
  sendObserverFrame(options: {
    readonly recipientPubkey: PubkeyInput;
    readonly agentPubkey: PubkeyInput;
    readonly frame: "telemetry" | "control";
    readonly encryptedContent: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  publishTurnMetric(options: {
    readonly ownerPubkey: PubkeyInput;
    readonly encryptedContent: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  createAuthTag(
    ownerSecretKey: Uint8Array,
    agentPubkey: PubkeyInput,
    conditions?: string,
  ): ParsedAuthTag;
  verifyAuthTag(
    authTag: string | readonly string[],
    agentPubkey: PubkeyInput,
    context?: { readonly kind?: number; readonly createdAt?: number },
  ): ParsedAuthTag;
}

export function createAgentsActions(transport: BuzzTransport): AgentsActions {
  return {
    archive(targetPubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildArchiveIdentityRequest(targetPubkey, options?.reason),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    unarchive(targetPubkey, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildUnarchiveIdentityRequest(targetPubkey, options?.reason),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    async archived(options): Promise<PubkeyHex[]> {
      const events = await transport.query(
        { kinds: [KIND.IA_ARCHIVED_LIST], limit: 1 },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const snapshot = events[0];
      if (!snapshot) return [];
      const out: PubkeyHex[] = [];
      for (const tag of snapshot.tags) {
        if (tag[0] === "p" && tag[1] !== undefined) out.push(tag[1].toLowerCase() as PubkeyHex);
      }
      return out;
    },

    grantRole(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildAgentRoleGrant({ ...options, revoke: false }),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    revokeRole(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildAgentRoleGrant({ ...options, revoke: true }),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    publishPersona(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildPersona(options),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    listPersonas(options): Promise<NostrEvent[]> {
      return transport.query(
        {
          kinds: [KIND.PERSONA],
          ...(options?.authorPubkey !== undefined ? { authors: [options.authorPubkey] } : {}),
          limit: options?.limit ?? 100,
        },
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    sendObserverFrame(options): Promise<PublishReceipt> {
      return transport.publishReceipt(buildAgentObserverFrame(options), {
        transport: "ws",
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    publishTurnMetric(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildAgentTurnMetric(options),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    createAuthTag: computeNipOaAuthTag,
    verifyAuthTag: verifyNipOaAuthTag,
  };
}

export function agentsActions(transport: BuzzTransport): { readonly agents: AgentsActions } {
  return { agents: createAgentsActions(transport) };
}
