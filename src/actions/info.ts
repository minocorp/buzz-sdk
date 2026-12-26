import type { PubkeyHex, RelayInfo } from "../protocol/types.js";
import type { BuzzTransport } from "../transport/runtime.js";

export interface InfoActions {
  get(options?: { readonly signal?: AbortSignal }): Promise<RelayInfo>;
  refresh(options?: { readonly signal?: AbortSignal }): Promise<RelayInfo>;
  hasExtension(extension: string, options?: { readonly signal?: AbortSignal }): Promise<boolean>;
  requireExtension(
    extension: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<RelayInfo>;
  relaySelf(options?: { readonly signal?: AbortSignal }): Promise<PubkeyHex | undefined>;
}

export function createInfoActions(transport: BuzzTransport): InfoActions {
  return {
    get: (opts) => transport.info.get(opts),
    refresh: (opts) => transport.info.refresh(opts),
    hasExtension: (ext, opts) => transport.info.hasExtension(ext, opts),
    requireExtension: (ext, opts) => transport.info.requireExtension(ext, opts),
    relaySelf: (opts) => transport.info.getRelaySelf(opts),
  };
}

export function infoActions(transport: BuzzTransport): { readonly info: InfoActions } {
  return { info: createInfoActions(transport) };
}
