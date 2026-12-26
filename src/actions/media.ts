import { BuzzTransportError, BuzzValidationError } from "../errors.js";
import { buildBlossomAuthEvent } from "../protocol/builders/domain.js";
import { encodeBase64, sha256Hex, utf8ToBytes } from "../protocol/crypto.js";
import { buildImetaTag, parseImetaTag } from "../protocol/imeta.js";
import type { BlobDescriptor, MediaAttachment, Tag } from "../protocol/types.js";
import { assertSameCommunityOrigin, resolveCommunityHttpUrl } from "../transport/relay-url.js";
import type { BuzzTransport } from "../transport/runtime.js";

const SAFE_MEDIA_SEGMENT_RE =
  /^[0-9a-f]{64}(?:\.[a-z0-9]{1,8}|\.thumb\.(?:webp|jpg)|\.(?:emoji|medium|large)\.webp)?$/;

export interface MediaActions {
  upload(options: {
    readonly data: Uint8Array;
    readonly mimeType: string;
    readonly usage?: string;
    readonly signal?: AbortSignal;
  }): Promise<BlobDescriptor>;
  download(
    urlOrPath: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<{
    readonly data: Uint8Array;
    readonly contentType: string | null;
    readonly size: number;
  }>;
  head(
    urlOrPath: string,
    options?: { readonly signal?: AbortSignal },
  ): Promise<{
    readonly exists: boolean;
    readonly contentType: string | null;
    readonly contentLength: number | null;
  }>;
  buildImeta(descriptor: BlobDescriptor, options?: { readonly alt?: string }): Tag;
  parseImeta(tag: Tag): MediaAttachment | undefined;
}

function resolveMediaPath(transport: BuzzTransport, input: string): string {
  const trimmed = input.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
    const parsed = assertSameCommunityOrigin(trimmed, transport.urls);
    if (!parsed.pathname.startsWith("/media/")) {
      throw new BuzzValidationError("media URL must point at a /media/ path", { field: "url" });
    }
    const seg = parsed.pathname.slice("/media/".length);
    if (!SAFE_MEDIA_SEGMENT_RE.test(seg)) {
      throw new BuzzValidationError(`Invalid media path segment: ${seg}`, { field: "url" });
    }
    return parsed.pathname;
  }
  if (trimmed.includes("://")) {
    throw new BuzzValidationError("media URL must use http:// or https://", { field: "url" });
  }
  const seg = trimmed.replace(/^\/?media\//, "");
  if (!SAFE_MEDIA_SEGMENT_RE.test(seg)) {
    throw new BuzzValidationError(`Invalid media path segment: ${seg}`, { field: "url" });
  }
  return `/media/${seg}`;
}

export function createMediaActions(transport: BuzzTransport): MediaActions {
  const signBlossomHeader = async (
    verb: "get" | "upload",
    sha256?: ReturnType<typeof sha256Hex>,
    usage?: string,
  ): Promise<string> => {
    const template = buildBlossomAuthEvent({
      verb,
      serverAuthority: transport.urls.authority,
      ...(sha256 !== undefined ? { sha256 } : {}),
      ...(usage !== undefined ? { usage } : {}),
    });
    const signed = await transport.signEvent(template);
    return `Nostr ${encodeBase64(utf8ToBytes(JSON.stringify(signed)))}`;
  };

  return {
    async upload(options): Promise<BlobDescriptor> {
      const hash = sha256Hex(options.data);
      const authHeader = await signBlossomHeader("upload", hash, options.usage);
      let res = await transport.http.request({
        method: "PUT",
        path: "/upload",
        body: options.data,
        contentType: options.mimeType,
        headers: { "X-SHA-256": hash },
        auth: "custom",
        authorizationHeader: authHeader,
        retryable: false,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
      if (res.status === 404 || res.status === 405) {
        res = await transport.http.request({
          method: "PUT",
          path: "/media/upload",
          body: options.data,
          contentType: options.mimeType,
          headers: { "X-SHA-256": hash },
          auth: "custom",
          authorizationHeader: authHeader,
          retryable: false,
          ...(options.signal !== undefined ? { signal: options.signal } : {}),
        });
      }
      if (!res.ok) {
        const text = await res.text();
        throw new BuzzTransportError(`Media upload failed (HTTP ${res.status}): ${text}`, {
          status: res.status,
          retryable: false,
        });
      }
      return (await res.json()) as BlobDescriptor;
    },

    async download(urlOrPath, options) {
      const path = resolveMediaPath(transport, urlOrPath);
      const fullUrl = resolveCommunityHttpUrl(transport.urls, path);
      assertSameCommunityOrigin(fullUrl, transport.urls);
      const authHeader = await signBlossomHeader("get");
      const res = await transport.http.request({
        method: "GET",
        path,
        auth: "custom",
        authorizationHeader: authHeader,
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
      if (!res.ok) {
        throw new BuzzTransportError(`Media download failed (HTTP ${res.status})`, {
          status: res.status,
          retryable: res.status >= 500,
        });
      }
      const data = new Uint8Array(await res.arrayBuffer());
      return {
        data,
        contentType: res.headers.get("content-type"),
        size: data.byteLength,
      };
    },

    async head(urlOrPath, options) {
      const path = resolveMediaPath(transport, urlOrPath);
      const authHeader = await signBlossomHeader("get");
      const res = await transport.http.request({
        method: "HEAD",
        path,
        auth: "custom",
        authorizationHeader: authHeader,
        retryable: true,
        ...(options?.signal !== undefined ? { signal: options.signal } : {}),
      });
      if (res.status === 404) {
        return { exists: false, contentType: null, contentLength: null };
      }
      if (!res.ok) {
        throw new BuzzTransportError(`Media HEAD failed (HTTP ${res.status})`, {
          status: res.status,
        });
      }
      const rawLen = res.headers.get("content-length");
      const contentLength = rawLen !== null ? Number.parseInt(rawLen, 10) : null;
      return {
        exists: true,
        contentType: res.headers.get("content-type"),
        contentLength:
          contentLength !== null && Number.isFinite(contentLength) ? contentLength : null,
      };
    },

    buildImeta: buildImetaTag,
    parseImeta: parseImetaTag,
  };
}

export function mediaActions(transport: BuzzTransport): { readonly media: MediaActions } {
  return { media: createMediaActions(transport) };
}
