import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// VERSION 由构建注入（Makefile 取 git describe，与 tcenter ldflags 同源）；dev 下为 dev。
const version = process.env.VERSION || 'dev'

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  server: {
    proxy: { '/v1': 'http://127.0.0.1:8090' },
  },
})
