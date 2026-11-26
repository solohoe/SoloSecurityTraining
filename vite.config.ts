import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { viteSingleFile } from 'vite-plugin-singlefile';

// Single-file build so the app can be published as one self-contained page
// (works offline once loaded, and opens on desktop and iPad).
export default defineConfig({
  plugins: [react(), viteSingleFile()],
  test: { globals: true, environment: 'node' },
});
