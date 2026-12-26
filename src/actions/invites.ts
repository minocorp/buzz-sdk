import type { BuzzTransport } from "../transport/runtime.js";

export interface InvitesActions {
  mint(options?: {
    readonly maxUses?: number;
    readonly expiresInSeconds?: number;
    readonly note?: string;
    readonly signal?: AbortSignal;
  }): Promise<Record<string, unknown>>;
  list(options?: { readonly signal?: AbortSignal }): Promise<readonly Record<string, unknown>[]>;
  revoke(
    code: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<Record<string, unknown>>;
  claim(
    code: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<Record<string, unknown>>;
  joinPolicy(options?: { readonly signal?: AbortSignal }): Promise<Record<string, unknown>>;
  acceptPolicy(
    payload: Readonly<Record<string, unknown>>,
    options?: { readonly signal?: AbortSignal },
  ): Promise<Record<string, unknown>>;
}

export function createInvitesActions(transport: BuzzTransport): InvitesActions {
  return {
    mint(options) {
      const body: Record<string, unknown> = {};
      if (options?.maxUses !== undefined) body.max_uses = options.maxUses;
      if (options?.expiresInSeconds !== undefined)
        body.expires_in_seconds = options.expiresInSeconds;
      if (options?.note !== undefined) body.note = options.note;
      return transport.http.requestJson<Record<string, unknown>>({
        method: "POST",
        path: "/api/invites",
        body: JSON.stringify(body),
        contentType: "application/json",
        auth: "nip98",
        retryable: false,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    list(options) {
      return transport.http.requestJson<readonly Record<string, unknown>[]>({
        method: "GET",
        path: "/api/invites",
        auth: "nip98",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    revoke(code, options) {
      return transport.http.requestJson<Record<string, unknown>>({
        method: "POST",
        path: "/api/invites/revoke",
        body: JSON.stringify({ code }),
        contentType: "application/json",
        auth: "nip98",
        retryable: false,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    claim(code, options) {
      return transport.http.requestJson<Record<string, unknown>>({
        method: "POST",
        path: "/api/invites/claim",
        body: JSON.stringify({ code }),
        contentType: "application/json",
        auth: "nip98",
        retryable: false,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    joinPolicy(options) {
      return transport.http.requestJson<Record<string, unknown>>({
        method: "GET",
        path: "/api/join-policy",
        auth: "none",
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },

    acceptPolicy(payload, options) {
      return transport.http.requestJson<Record<string, unknown>>({
        method: "POST",
        path: "/api/invites/accept-policy",
        body: JSON.stringify(payload),
        contentType: "application/json",
        auth: "nip98",
        retryable: false,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
    },
  };
}

export function invitesActions(transport: BuzzTransport): { readonly invites: InvitesActions } {
  return { invites: createInvitesActions(transport) };
}
