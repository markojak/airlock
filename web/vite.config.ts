import { defineConfig } from "vite";

export default defineConfig({
  optimizeDeps: { exclude: ["unkernel"] },
  build: { target: "es2024", chunkSizeWarningLimit: 2048 },
});
