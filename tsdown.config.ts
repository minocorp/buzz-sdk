import type { UserConfig } from "tsdown";

const config: UserConfig = {
  entry: {
    index: "src/index.ts",
    errors: "src/errors.ts",
    "protocol/index": "src/protocol/index.ts",
    "transport/index": "src/transport/index.ts",
    "signers/index": "src/signers/index.ts",
    "desktop/index": "src/desktop/index.ts",
    "broker/index": "src/broker/index.ts",
    "operator/index": "src/operator/index.ts",
    "huddle/index": "src/huddle/index.ts",
    "actions/index": "src/actions/index.ts",
  },
  format: ["esm"],
  dts: false,
  sourcemap: true,
  clean: true,
  target: "es2023",
  platform: "neutral",
  external: [/^node:/],
  outExtensions: () => ({ js: ".js" }),
};

export default config;
