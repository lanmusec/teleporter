import type { AppSettings } from './types'

export const DEFAULT_SETTINGS: AppSettings = {
  center: '',
  deviceName: 'My PC',
  socksListen: '127.0.0.1:1080',
  preferredGateway: '',
  autoStart: false,
  closeToTray: true,
}
