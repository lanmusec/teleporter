import type { AppSettings } from './types'

export const DEFAULT_SETTINGS: AppSettings = {
  center: '',
  deviceName: 'My PC',
  socksListen: '127.0.0.1:1080',
  httpListen: '127.0.0.1:1081',
  preferredGateway: '',
  udpEnabled: true,
  autoStart: false,
  closeToTray: true,
  systemProxyEnabled: false,
}
