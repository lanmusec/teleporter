import path from 'node:path'
import { app, clipboard, Menu, nativeImage, Tray } from 'electron'
import type { EngineManager } from './engine-manager'
import type { TrafficModeController } from './traffic-mode/controller'
import { systemProxyStatusText } from '../shared/system-proxy'
import { DEFAULT_TRAFFIC_MODE_STATE, DEFAULT_TUN_STATE } from '../shared/tun'
import { tunPhaseText, tunStatusText } from '../shared/tun-status'
import {
  DEFAULT_LANGUAGE,
  normalizeLanguage,
  translate,
  type Language,
  type MessageKey,
  type MessageParams,
} from '../shared/i18n'
import type { EngineStatus, SystemProxyState, TrafficModeState, TunState } from '../shared/types'

const STATE_KEYS: Record<EngineStatus['state'], MessageKey> = {
  locked: 'state.locked',
  enrolling: 'state.enrolling',
  connecting: 'state.connecting',
  online: 'state.online',
  unauthorized: 'state.unauthorized',
  error: 'state.error',
  stopped: 'state.stopped',
}

export class TrayController {
  private tray: Tray | null = null
  private status: EngineStatus = { state: 'locked', traffic_up: 0, traffic_down: 0 }
  private systemProxy: SystemProxyState = { desired: false, phase: 'disabled' }
  private tun: TunState = DEFAULT_TUN_STATE
  private trafficMode: TrafficModeState = DEFAULT_TRAFFIC_MODE_STATE
  private language: Language = DEFAULT_LANGUAGE

  constructor(
    private readonly manager: EngineManager,
    private readonly modeController: TrafficModeController,
    private readonly showWindow: () => void,
    private readonly quit: () => void,
  ) {}

  setLanguage(language: Language): void {
    this.language = normalizeLanguage(language)
    this.rebuild()
  }

  create(): void {
    const iconName = process.platform === 'darwin' ? 'trayTemplate.png' : 'tray.png'
    const icon = nativeImage.createFromPath(path.join(app.getAppPath(), 'assets', iconName))
    const image = process.platform === 'darwin' ? icon : icon.resize({ width: 20, height: 20 })
    if (process.platform === 'darwin') image.setTemplateImage(true)
    this.tray = new Tray(image)
    this.tray.setToolTip('tporter')
    // macOS 上 setContextMenu 接管点击事件：只弹菜单，不唤起主窗口。
    if (process.platform !== 'darwin') this.tray.on('click', this.showWindow)
    this.rebuild()
  }

  update(status: EngineStatus): void {
    this.status = status
    this.rebuild()
  }

  updateSystemProxy(state: SystemProxyState): void {
    this.systemProxy = state
    this.rebuild()
  }

  updateTun(state: TunState): void {
    this.tun = state
    this.rebuild()
  }

  updateTrafficMode(state: TrafficModeState): void {
    this.trafficMode = state
    this.rebuild()
  }

  private text(key: MessageKey, params?: MessageParams): string {
    return translate(this.language, key, params)
  }

  private rebuild(): void {
    if (!this.tray) return
    const { status, systemProxy, tun, trafficMode } = this
    const stateLabel = this.text(STATE_KEYS[status.state] ?? 'state.locked')
    const online = status.state === 'online'
    const socks = status.socks_addr || this.text('tray.notStarted')
    const http = status.http_addr || ''
    const tunMode = trafficMode.mode === 'tun'
    const modeLabel = this.text(tunMode ? 'trafficMode.tun' : 'trafficMode.proxy')
    this.tray.setToolTip(
      `tporter · ${stateLabel} · ${modeLabel}${tunMode ? ` · ${tunPhaseText(tun.phase, this.language)}` : ''}${online ? ` · SOCKS ${socks}` : ''}${online && http ? ` · HTTP ${http}` : ''}`,
    )
    const busy = systemProxy.phase === 'installing' || systemProxy.phase === 'enabling' || systemProxy.phase === 'restoring'
    const canToggle =
      !busy &&
      !trafficMode.switching &&
      systemProxy.phase !== 'unsupported' &&
      (online || systemProxy.phase === 'active')
    this.tray.setContextMenu(
      Menu.buildFromTemplate([
        { label: this.text('tray.status', { state: stateLabel }), enabled: false },
        { label: this.text('tray.mode', { mode: modeLabel }), enabled: false },
        ...(tunMode
          ? [{ label: this.text('tray.tunStatus', { state: tunStatusText(tun, this.language) }), enabled: false }]
          : []),
        { label: this.text('tray.socks', { addr: socks }), enabled: false },
        ...(online && http
          ? [{ label: this.text('tray.http', { addr: http }), enabled: false }]
          : []),
        ...(tunMode
          ? []
          : [
              {
                label: this.text('tray.systemProxy', {
                  state: systemProxyStatusText(systemProxy, this.language),
                }),
                enabled: canToggle,
                click: () => {
                  void this.modeController.setSystemProxy(!systemProxy.desired).catch(() => undefined)
                },
              },
            ]),
        { type: 'separator' },
        {
          label: this.text('tray.openWindow'),
          click: () => this.showWindow(),
        },
        {
          label: online ? this.text('tray.disconnect') : this.text('tray.connect'),
          click: () => {
            void (online ? this.manager.lock() : this.manager.unlock()).catch(() => undefined)
          },
          enabled: online || this.manager.identity() !== null,
        },
        {
          label: this.text('tray.copySocks'),
          enabled: online,
          click: () => clipboard.writeText(socks),
        },
        {
          label: this.text('tray.copyHttp'),
          enabled: online && Boolean(http),
          click: () => clipboard.writeText(http),
        },
        { type: 'separator' },
        { label: this.text('tray.quit'), click: () => this.quit() },
      ]),
    )
  }

  destroy(): void {
    this.tray?.destroy()
    this.tray = null
  }
}
