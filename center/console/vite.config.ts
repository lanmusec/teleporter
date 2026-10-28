import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// VERSION 由构建注入（来自仓库根目录 VERSION，与 tcenter ldflags 同源）；
// 单独构建时回退到 package.json，避免显示 commit id。
const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'))
const version = process.env.VERSION || pkg.version

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  server: {
    proxy: { '/v1': 'http://127.0.0.1:8090' },
  },
})
