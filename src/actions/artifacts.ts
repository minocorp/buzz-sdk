import {
  type Artifact,
  type ArtifactInput,
  type ArtifactQueryOptions,
  buildArtifact,
  buildArtifactQueryFilter,
  buildArtifactRemoval,
  decodeArtifact,
} from "../protocol/nip-ar.js";
import type { ChannelIdInput, PublishReceipt } from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface ArtifactsActions {
  put(input: ArtifactInput & { readonly signal?: AbortSignal }): Promise<{
    readonly id: string;
    readonly receipt: PublishReceipt;
  }>;
  remove(options: {
    readonly id: string;
    readonly channelId: ChannelIdInput;
    readonly reason?: string;
    readonly signal?: AbortSignal;
  }): Promise<PublishReceipt>;
  query(options: ArtifactQueryOptions & { readonly signal?: AbortSignal }): Promise<Artifact[]>;
  count(options: ArtifactQueryOptions & { readonly signal?: AbortSignal }): Promise<number>;
}

export function createArtifactsActions(transport: BuzzTransport): ArtifactsActions {
  return {
    async put(input) {
      const event = buildArtifact(input);
      const id = event.tags.find((t) => t[0] === "d")?.[1] ?? "";
      const receipt = await transport.publishReceipt(
        event,
        input.signal ? { signal: input.signal } : undefined,
      );
      return { id, receipt };
    },

    remove(options): Promise<PublishReceipt> {
      return transport.publishReceipt(
        buildArtifactRemoval(options),
        options.signal ? { signal: options.signal } : undefined,
      );
    },

    async query(options): Promise<Artifact[]> {
      const filter = buildArtifactQueryFilter(options);
      const events = await transport.query(
        filter,
        options.signal ? { signal: options.signal } : undefined,
      );
      const out: Artifact[] = [];
      for (const ev of events) {
        const decoded = decodeArtifact(ev);
        if (decoded !== undefined) out.push(decoded);
      }
      return out;
    },

    async count(options): Promise<number> {
      const filter = buildArtifactQueryFilter(options);
      const res = await transport.count(
        filter,
        options.signal ? { signal: options.signal } : undefined,
      );
      return res.count;
    },
  };
}

export function artifactsActions(transport: BuzzTransport): {
  readonly artifacts: ArtifactsActions;
} {
  return { artifacts: createArtifactsActions(transport) };
}
