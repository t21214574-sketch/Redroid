import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dev server proxies the API to a locally running control plane, so the panel
// can be developed without CORS and without rebuilding the Go binary. The target is
// a constant on purpose: reading it from the environment would drag Node typings
// into a browser-only project for one string.
const target = "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      "/slots": target,
      "/leases": target,
      "/healthz": target,
    },
  },
});
