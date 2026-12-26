import { buildDeleteMessage } from "../protocol/builders/message.js";
import {
  buildWorkflowApproval,
  buildWorkflowDef,
  buildWorkflowTrigger,
} from "../protocol/builders/domain.js";
import { normalizeChannelId } from "../protocol/crypto.js";
import { KIND } from "../protocol/kinds.js";
import type {
  ChannelIdInput,
  EventIdInput,
  NostrEvent,
  PublishReceipt,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface WorkflowsActions {
  create(options: {
    readonly id?: ChannelIdInput;
    readonly channelId?: ChannelIdInput;
    readonly yaml: string;
    readonly enabled?: boolean;
    readonly signal?: AbortSignal;
  }): Promise<{ readonly workflowId: string; readonly receipt: PublishReceipt }>;
  list(options?: {
    readonly channelId?: ChannelIdInput;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<NostrEvent[]>;
  delete(
    workflowEventId: EventIdInput,
    options?: { readonly signal?: AbortSignal },
  ): Promise<PublishReceipt>;
  trigger(
    workflowId: ChannelIdInput,
    options?: {
      readonly payload?: Readonly<Record<string, unknown>>;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishReceipt>;
  runs(
    workflowId: ChannelIdInput,
    options?: { readonly limit?: number; readonly signal?: AbortSignal },
  ): Promise<readonly Record<string, unknown>[]>;
  runApprovals(
    workflowId: ChannelIdInput,
    runId: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<readonly Record<string, unknown>[]>;
  approve(options: {
    readonly workflowId: ChannelIdInput;
    readonly runId: string;
    readonly stepId?: string;
    readonly note?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  deny(options: {
    readonly workflowId: ChannelIdInput;
    readonly runId: string;
    readonly stepId?: string;
    readonly note?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  webhook(options: {
    readonly hookId: string;
    readonly secret: string;
    readonly payload: Readonly<Record<string, unknown>>;
    readonly signal?: AbortSignal;
  }): Promise<unknown>;
}

export function createWorkflowsActions(transport: BuzzTransport): WorkflowsActions {
  return {
    async create(options) {
      const { workflowId, event } = buildWorkflowDef(options);
      const receipt = await transport.publishReceipt(
        event,
        options.signal ? { signal: options.signal } : undefined,
      );
      return { workflowId, receipt };
    },

    list(options): Promise<NostrEvent[]> {
      return transport.query(
        {
          kinds: [KIND.WORKFLOW_DEF],
          ...(options?.channelId !== undefined
            ? { "#h": [normalizeChannelId(options.channelId)] }
            : {}),
          limit: options?.limit ?? 100,
        },
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    delete(workflowEventId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildDeleteMessage({
          targetEventId: workflowEventId,
          targetKind: KIND.WORKFLOW_DEF,
        }),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    trigger(workflowId, options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildWorkflowTrigger(workflowId, options?.payload),
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    runs(workflowId, options): Promise<readonly Record<string, unknown>[]> {
      const id = normalizeChannelId(workflowId, "workflowId");
      return transport.http.requestJson<readonly Record<string, unknown>[]>({
        method: "GET",
        path: `/workflows/${id}/runs`,
        ...(options?.limit !== undefined ? { query: { limit: options.limit } } : {}),
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    runApprovals(workflowId, runId, options): Promise<readonly Record<string, unknown>[]> {
      const id = normalizeChannelId(workflowId, "workflowId");
      return transport.http.requestJson<readonly Record<string, unknown>[]>({
        method: "GET",
        path: `/workflows/${id}/runs/${encodeURIComponent(runId)}/approvals`,
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    approve(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildWorkflowApproval({ ...options, approved: true }),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    deny(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildWorkflowApproval({ ...options, approved: false }),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    webhook(options): Promise<unknown> {
      return transport.http.requestJson({
        method: "POST",
        path: `/hooks/${encodeURIComponent(options.hookId)}`,
        body: JSON.stringify(options.payload),
        contentType: "application/json",
        auth: "none",
        headers: { "X-Buzz-Webhook-Secret": options.secret },
        retryable: false,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    },
  };
}

export function workflowsActions(transport: BuzzTransport): {
  readonly workflows: WorkflowsActions;
} {
  return { workflows: createWorkflowsActions(transport) };
}
