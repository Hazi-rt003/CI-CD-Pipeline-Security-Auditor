import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// During development, API calls to /api are forwarded to the FastAPI
// backend, so the browser sees a single origin (no CORS needed).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": process.env.VITE_API_TARGET || "http://localhost:8000",
    },
  },
});
