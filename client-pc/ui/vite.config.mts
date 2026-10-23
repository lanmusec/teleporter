import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

const version = process.env.VERSION || '0.1.0'

export default defineConfig({
  root: 'renderer',
  base: './',
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  build: {
    outDir: '../dist/renderer',
    emptyOutDir: true,
  },
})
