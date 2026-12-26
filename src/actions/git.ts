import {
  buildGitIssue,
  buildGitPatch,
  buildGitPrUpdate,
  buildGitPullRequest,
  buildGitStatus,
  buildRepoAnnouncement,
  type GitStatusValue,
} from "../protocol/builders/domain.js";
import { KIND } from "../protocol/kinds.js";
import {
  buildProject,
  decodeProject,
  type ProjectInput,
  type ProjectRecord,
} from "../protocol/nip-mp.js";
import type {
  ChannelIdInput,
  EventIdInput,
  NostrEvent,
  PubkeyInput,
  PublishReceipt,
  Tag,
} from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface GitActions {
  announceRepo(input: {
    readonly repoId: string;
    readonly name?: string;
    readonly description?: string;
    readonly cloneUrls?: readonly string[];
    readonly webUrls?: readonly string[];
    readonly channelId?: ChannelIdInput;
    readonly extraTags?: readonly Tag[];
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  listRepos(options?: {
    readonly ownerPubkey?: PubkeyInput;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<NostrEvent[]>;
  openPr(input: {
    readonly repoCoord: string;
    readonly subject: string;
    readonly body: string;
    readonly commit: string;
    readonly cloneUrl?: string;
    readonly branchName?: string;
    readonly mergeBase?: string;
    readonly labels?: readonly string[];
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  updatePr(input: {
    readonly prEventId: EventIdInput;
    readonly repoCoord: string;
    readonly commit: string;
    readonly mergeBase?: string;
    readonly comment?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  listPrs(options: {
    readonly repoCoord: string;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<NostrEvent[]>;
  openIssue(input: {
    readonly repoCoord: string;
    readonly subject: string;
    readonly body: string;
    readonly labels?: readonly string[];
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  listIssues(options: {
    readonly repoCoord: string;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<NostrEvent[]>;
  submitPatch(input: {
    readonly repoCoord: string;
    readonly patch: string;
    readonly commit?: string;
    readonly parentCommit?: string;
    readonly rootPatchId?: EventIdInput;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  setStatus(input: {
    readonly targetEventId: EventIdInput;
    readonly repoCoord: string;
    readonly status: GitStatusValue;
    readonly mergeCommit?: string;
    readonly comment?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  putProject(input: ProjectInput & { readonly signal?: AbortSignal }): Promise<PublishReceipt>;
  listProjects(options?: {
    readonly ownerPubkey?: PubkeyInput;
    readonly limit?: number;
    readonly signal?: AbortSignal;
  }): Promise<ProjectRecord[]>;
}

export function createGitActions(transport: BuzzTransport): GitActions {
  return {
    announceRepo(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildRepoAnnouncement(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    listRepos(options): Promise<NostrEvent[]> {
      return transport.query(
        {
          kinds: [KIND.GIT_REPO_ANNOUNCEMENT],
          ...(options?.ownerPubkey !== undefined ? { authors: [options.ownerPubkey] } : {}),
          limit: options?.limit ?? 100,
        },
        options?.signal ? { signal: options.signal } : undefined,
      );
    },

    openPr(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildGitPullRequest(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    updatePr(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildGitPrUpdate(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    listPrs(options): Promise<NostrEvent[]> {
      return transport.query(
        { kinds: [KIND.GIT_PULL_REQUEST], "#a": [options.repoCoord], limit: options.limit ?? 100 },
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    openIssue(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildGitIssue(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    listIssues(options): Promise<NostrEvent[]> {
      return transport.query(
        { kinds: [KIND.GIT_ISSUE], "#a": [options.repoCoord], limit: options.limit ?? 100 },
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    submitPatch(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildGitPatch(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    setStatus(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildGitStatus(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    putProject(input): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildProject(input),
        input.signal ? { signal: input.signal } : undefined,
      );
    },

    async listProjects(options): Promise<ProjectRecord[]> {
      const events = await transport.query(
        {
          kinds: [KIND.PROJECT],
          ...(options?.ownerPubkey !== undefined ? { authors: [options.ownerPubkey] } : {}),
          limit: options?.limit ?? 100,
        },
        options?.signal ? { signal: options.signal } : undefined,
      );
      const out: ProjectRecord[] = [];
      for (const ev of events) {
        const decoded = decodeProject(ev);
        if (decoded !== undefined) out.push(decoded);
      }
      return out;
    },
  };
}

export function gitActions(transport: BuzzTransport): { readonly git: GitActions } {
  return { git: createGitActions(transport) };
}
