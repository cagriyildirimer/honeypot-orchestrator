import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev proxy target; override for a backend outside docker compose, e.g.
// VITE_API_TARGET=http://127.0.0.1:8000 npm run dev
const apiTarget = process.env.VITE_API_TARGET || 'http://backend:8000'

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 3000,
    proxy: {
      '/api': apiTarget,
      '/stream': apiTarget,
    }
  },
  build: {
    rollupOptions: {
      input: {
        main: './index.html',
        login: './login.html'
      }
    }
  }
})
