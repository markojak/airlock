import { defineConfig } from "vite";

/** In development, the page runs on Vite and the API on `wrangler dev`. */
const worker = "http://localhost:8787";

export default defineConfig({
  optimizeDeps: { exclude: ["unkernel"] },
  build: { target: "es2024", chunkSizeWarningLimit: 2048 },
  server: {
    proxy: {
      "/api": worker,
      "/mirror": worker,
      "/relay": { target: worker, ws: true },
    },
  },
});
