/// <reference types="vite/client" />

import type { TeleporterAPI } from '../../src/shared/types'

declare global {
  interface Window {
    teleporter: TeleporterAPI
  }
  const __APP_VERSION__: string
}

export {}
