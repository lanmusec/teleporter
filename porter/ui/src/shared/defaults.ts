import { DEFAULT_LANGUAGE } from './i18n'
import type { AppSettings } from './types'

export const DEFAULT_SETTINGS: AppSettings = {
  language: DEFAULT_LANGUAGE,
  center: '',
  deviceName: '',
  socksListen: '127.0.0.1:1080',
  httpListen: '127.0.0.1:1081',
  preferredGateway: '',
  udpEnabled: true,
  autoStart: false,
  closeToTray: true,
  systemProxyEnabled: false,
  trafficMode: 'proxy',
  tunDnsFallback: true,
  tunDnsSuffixes: [],
}
