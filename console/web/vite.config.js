import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Built bundle is served by the FastAPI backend from console/web/dist.
// In dev (`npm run dev`), proxy API calls to the backend so there is no CORS
// dance and the demo is one origin. Backend port is config-driven (.env);
// the dev proxy default matches console/app.py's default (8800), overridable
// via VITE_API_TARGET — no hardcoded deployment value baked into the build.
export default defineConfig({
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true },
  server: {
    proxy: ["/validate", "/report", "/health"].reduce((acc, p) => {
      acc[p] = { target: process.env.VITE_API_TARGET || "http://127.0.0.1:8800", changeOrigin: true };
      return acc;
    }, {}),
  },
});
