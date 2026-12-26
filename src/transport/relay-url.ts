import { BuzzValidationError } from "../errors.js";

export interface CommunityUrls {
  /** Normalized HTTP base URL without trailing slash (e.g. `https://community.example.org`). */
  readonly httpBaseUrl: string;
  /** Normalized WebSocket URL (e.g. `wss://community.example.org`). */
  readonly wsUrl: string;
  /** Normalized `origin` (`scheme://host[:port]`). */
  readonly origin: string;
  /** Host authority (`host[:port]`, default ports omitted) for Blossom `server` tags. */
  readonly authority: string;
}

/**
 * Parse and normalize a community relay URL (`bare.host`, `http://`, `https://`, `ws://`, `wss://`).
 * Enforces a single authoritative community origin.
 */
export function parseCommunityUrls(raw: string): CommunityUrls {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new BuzzValidationError("relay URL must not be empty", { field: "relay" });
  }
  const withScheme = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch (err) {
    throw new BuzzValidationError(`Invalid relay URL: ${raw}`, { field: "relay", cause: err });
  }
  if (parsed.username || parsed.password) {
    throw new BuzzValidationError("relay URL must not contain credentials", { field: "relay" });
  }

  let httpProto: "http:" | "https:";
  let wsProto: "ws:" | "wss:";
  if (parsed.protocol === "http:" || parsed.protocol === "ws:") {
    httpProto = "http:";
    wsProto = "ws:";
  } else if (parsed.protocol === "https:" || parsed.protocol === "wss:") {
    httpProto = "https:";
    wsProto = "wss:";
  } else {
    throw new BuzzValidationError(`Unsupported relay URL protocol: ${parsed.protocol}`, {
      field: "relay",
    });
  }

  const pathname = parsed.pathname.replace(/\/+$/, "");
  const httpUrl = new URL(parsed.toString());
  httpUrl.protocol = httpProto;
  httpUrl.pathname = pathname;
  httpUrl.search = "";
  httpUrl.hash = "";

  const wsUrlObj = new URL(httpUrl.toString());
  wsUrlObj.protocol = wsProto;

  const httpBaseUrl = `${httpUrl.origin}${pathname}`;
  const wsUrl = `${wsUrlObj.origin}${pathname}`;

  return {
    httpBaseUrl,
    wsUrl,
    origin: httpUrl.origin,
    authority: httpUrl.host,
  };
}

/** Resolve a relay-relative path (e.g. `/events`) against a normalized `CommunityUrls`. */
export function resolveCommunityHttpUrl(urls: CommunityUrls, path: string): string {
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${urls.httpBaseUrl}${cleanPath}`;
}

/** Verify that `targetUrl` matches the bound community's origin (Blossom anti-phishing guard). */
export function assertSameCommunityOrigin(targetUrl: string, urls: CommunityUrls): URL {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch (err) {
    throw new BuzzValidationError(`Invalid URL: ${targetUrl}`, { cause: err });
  }
  if (parsed.origin !== urls.origin) {
    throw new BuzzValidationError(
      `Refusing to sign request for foreign origin ${parsed.origin} (bound to ${urls.origin})`,
    );
  }
  return parsed;
}
