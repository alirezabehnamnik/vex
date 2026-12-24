import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
// https://vite.dev/config/
export default defineConfig(() => ({
  plugins: [react()],

  // Keep Rust errors on screen.
  clearScreen: false,
  // Tauri expects this port.
  server: {
    port: 5173,
    strictPort: true,
    host: "127.0.0.1",
    watch: {
      ignored: ["**/src-tauri/**"],
    },
  },
}));
