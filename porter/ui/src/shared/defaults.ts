import { DEFAULT_LANGUAGE } from './i18n'
import type { AppSettings } from './types'

export const DEFAULT_SETTINGS: AppSettings = {
  language: DEFAULT_LANGUAGE,
  center: '',
  deviceName: '',
  autoStart: false,
  closeToTray: true,
  relayOnly: false,
}
