import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

/// The markdown pipeline runs in a Web Worker (src/render/worker.ts), which
/// has no `document`. Two of its packages ship a `browser` build that uses
/// the DOM as soon as it loads (`decode-named-character-reference` decodes
/// entities with an <i> element; `hast-util-from-html-isomorphic` parses with
/// DOMParser and <template>), so the worker died on its first line. Both
/// publish a `worker` build too, but Vite resolves a worker's imports with
/// the page's conditions. These point the two at their plain JavaScript
/// builds, which is also what the tests run. Nothing on the page imports
/// either of them.
const domFree = (pkg: string) => ({
  find: new RegExp(`^${pkg}$`),
  replacement: fileURLToPath(import.meta.resolve(pkg)),
});

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: [domFree("decode-named-character-reference"), domFree("hast-util-from-html-isomorphic")],
  },
  build: {
    outDir: "dist",
    target: "es2022",
    sourcemap: false,
    rollupOptions: {
      input: {
        main: resolve(__dirname, "index.html"),
        gone: resolve(__dirname, "gone.html"),
      },
      output: {
        manualChunks: {
          monaco: ["monaco-editor", "@monaco-editor/react"],
          // The markdown pipeline (unified, remark, rehype, katex,
          // highlight.js) is no longer here: it runs only in the preview's
          // worker (src/render/worker.ts), which Vite bundles as a file of
          // its own. Naming it here would emit an empty chunk.
          vendor: ["react", "react-dom", "yjs"],
        },
      },
    },
  },
  server: {
    proxy: {
      "/api": "http://127.0.0.1:3000",
      "/socket": { target: "ws://127.0.0.1:3000", ws: true },
    },
  },
});
