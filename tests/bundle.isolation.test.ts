import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const RUNTIME_NEUTRAL_DIST_FILES = [
  "dist/index.js",
  "dist/errors.js",
  "dist/protocol/index.js",
  "dist/transport/index.js",
  "dist/signers/index.js",
  "dist/broker/index.js",
  "dist/operator/index.js",
  "dist/huddle/index.js",
  "dist/actions/index.js",
];

describe("Runtime-neutral bundle isolation", () => {
  it("keeps node:* imports strictly isolated to buzz-sdk/desktop (entrypoints and shared chunks)", () => {
    const root = process.cwd();
    const built = RUNTIME_NEUTRAL_DIST_FILES.every((f) => existsSync(join(root, f)));
    if (!built) return;

    for (const rel of RUNTIME_NEUTRAL_DIST_FILES) {
      const code = readFileSync(join(root, rel), "utf8");
      expect(code, `${rel} must not import node:*`).not.toMatch(/from\s+["']node:/);
    }

    // Verify no shared chunk at dist/*.js imports node:* either
    const topChunks = readdirSync(join(root, "dist")).filter((f) => f.endsWith(".js"));
    for (const chunk of topChunks) {
      const code = readFileSync(join(root, "dist", chunk), "utf8");
      expect(code, `dist/${chunk} must not import node:*`).not.toMatch(/from\s+["']node:/);
    }

    const desktopCode = readFileSync(join(root, "dist/desktop/index.js"), "utf8");
    expect(desktopCode).toMatch(/from\s+["']node:/);
  });
});
