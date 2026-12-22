import { defineConfig } from "vitest/config";

export default defineConfig({
  // The package names its entry only in "module", which node's resolution
  // does not read, so a test could not even stand in for it by name.
  resolve: { alias: [{ find: /^monaco-editor$/, replacement: "monaco-editor/esm/vs/editor/editor.main.js" }] },
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
    testTimeout: 30_000,
  },
});
