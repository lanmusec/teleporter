import path from 'node:path'
import { app, Menu, nativeImage, Tray } from 'electron'
import type { EngineManager } from './engine-manager'
import {
  DEFAULT_LANGUAGE,
  normalizeLanguage,
  translate,
  type Language,
  type MessageKey,
  type MessageParams,
} from '../shared/i18n'
import type { EngineStatus, HelperState } from '../shared/types'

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
  private helper: HelperState = { phase: 'unsupported' }
  private language: Language = DEFAULT_LANGUAGE

  constructor(
    private readonly manager: EngineManager,
    private readonly showWindow: () => void,
    private readonly quit: () => void,
    language: unknown,
  ) {
    this.language = normalizeLanguage(language)
  }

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
    if (process.platform !== 'darwin') this.tray.on('click', this.showWindow)
    this.rebuild()
  }

  update(status: EngineStatus): void {
    this.status = status
    this.rebuild()
  }

  updateHelper(state: HelperState): void {
    this.helper = state
    this.rebuild()
  }

  private text(key: MessageKey, params?: MessageParams): string {
    return translate(this.language, key, params)
  }

  private rebuild(): void {
    if (!this.tray) return
    const stateLabel = this.text(STATE_KEYS[this.status.state] ?? 'state.locked')
    const online = this.status.state === 'online'
    const vip = this.status.virtual_ip || this.text('tray.notConnected')
    const capture = this.status.capture_state || this.text('home.captureDisabled')
    this.tray.setToolTip(`tporter · ${stateLabel} · ${vip}`)
    this.tray.setContextMenu(
      Menu.buildFromTemplate([
        { label: this.text('tray.status', { state: stateLabel }), enabled: false },
        { label: this.text('tray.virtualIp', { vip }), enabled: false },
        { label: this.text('tray.capture', { capture }), enabled: false },
        ...(this.helper.phase === 'error' || this.helper.phase === 'not_installed'
          ? [{ label: this.text(`helper.${this.helper.phase}`), enabled: false }]
          : []),
        { type: 'separator' },
        { label: this.text('tray.openWindow'), click: () => this.showWindow() },
        {
          label: online ? this.text('tray.disconnect') : this.text('tray.connect'),
          enabled: online || this.manager.identity() !== null,
          click: () => {
            void (online ? this.manager.lock() : this.manager.unlock()).catch(() => undefined)
          },
        },
        { type: 'separator' },
        { label: this.text('tray.quit'), click: () => this.quit() },
      ]),
    )
  }
}
