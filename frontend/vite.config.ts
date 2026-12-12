/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      // Dev only: the Go API on its loopback listener (SERVER_USE_SSL=false).
      "/api": "http://127.0.0.1:8443",
    },
  },
  test: {
    environment: "jsdom",
  },
});
