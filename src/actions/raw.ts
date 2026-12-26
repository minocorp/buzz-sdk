import type {
  BuzzQueryFilter,
  BuzzSubscription,
  NostrEvent,
  NostrFilter,
  PublishOutcome,
  UnsignedEvent,
} from "../protocol/types.js";
import type { HttpRequestOptions } from "../transport/http.js";
import type { BuzzTransport } from "../transport/runtime.js";

/** Low-level protocol escape hatch for future kinds, custom filters, and direct REST calls. */
export interface RawActions {
  query(
    filters: BuzzQueryFilter | readonly BuzzQueryFilter[],
    options?: { readonly verify?: boolean; readonly signal?: AbortSignal },
  ): Promise<NostrEvent[]>;
  count(
    filters: BuzzQueryFilter | readonly BuzzQueryFilter[],
    options?: { readonly signal?: AbortSignal },
  ): Promise<{ readonly count: number; readonly approximate?: boolean }>;
  sign(template: UnsignedEvent): Promise<NostrEvent>;
  publish(
    template: UnsignedEvent,
    options?: {
      readonly transport?: "http" | "ws";
      readonly throwOnReject?: boolean;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishOutcome>;
  publishSigned(
    event: NostrEvent,
    options?: {
      readonly transport?: "http" | "ws";
      readonly throwOnReject?: boolean;
      readonly signal?: AbortSignal;
    },
  ): Promise<PublishOutcome>;
  subscribe(filters: readonly NostrFilter[]): BuzzSubscription<NostrEvent>;
  http<T = unknown>(options: HttpRequestOptions): Promise<T>;
}

export function createRawActions(transport: BuzzTransport): RawActions {
  return {
    query: (filters, opts) => transport.query(filters, opts),
    count: (filters, opts) => transport.count(filters, opts),
    sign: (template) => transport.signEvent(template),
    publish: (template, opts) => transport.publish(template, opts),
    publishSigned: (event, opts) => transport.publishSigned(event, opts),
    subscribe: (filters) => transport.subscribe(filters, (ev) => ev),
    http: <T = unknown>(opts: HttpRequestOptions): Promise<T> =>
      transport.http.requestJson<T>(opts),
  };
}

export function rawActions(transport: BuzzTransport): { readonly raw: RawActions } {
  return { raw: createRawActions(transport) };
}
