import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// `npm run dev` proxies /api to Flask on port 5000.
// `npm run build` writes static files to frontend/dist, which Flask serves.
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', emptyOutDir: true, sourcemap: false,
           modulePreload: { polyfill: false } },   // no inline script, so the strict CSP holds
  server: { proxy: { '/api': 'http://127.0.0.1:5000' } },
})
