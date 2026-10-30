import { readFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// VERSION is injected by the build (from the repo-root VERSION file, same source as tcenter ldflags);
// standalone builds fall back to package.json to avoid showing a commit id.
const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8'))
const version = process.env.VERSION || pkg.version

export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(version) },
  server: {
    proxy: { '/v1': 'http://127.0.0.1:8090' },
  },
})
