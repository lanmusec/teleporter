import path from 'node:path'
import { app, clipboard, Menu, nativeImage, Tray } from 'electron'
import type { EngineManager } from './engine-manager'
import type { SystemProxyController } from './system-proxy/controller'
import { systemProxyStatusText } from '../shared/system-proxy'
import type { EngineStatus, SystemProxyState } from '../shared/types'

export class TrayController {
  private tray: Tray | null = null
  private status: EngineStatus = { state: 'locked', traffic_up: 0, traffic_down: 0 }
  private systemProxy: SystemProxyState = { desired: false, phase: 'disabled' }

  constructor(
    private readonly manager: EngineManager,
    private readonly proxy: SystemProxyController,
    private readonly showWindow: () => void,
    private readonly quit: () => void,
  ) {}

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

  private rebuild(): void {
    if (!this.tray) return
    const { status, systemProxy } = this
    const stateLabel = stateText(status.state)
    const online = status.state === 'online'
    const socks = status.socks_addr || '未启动'
    const http = status.http_addr || ''
    this.tray.setToolTip(
      `tporter · ${stateLabel}${online ? ` · SOCKS ${socks}` : ''}${online && http ? ` · HTTP ${http}` : ''}`,
    )
    const busy = systemProxy.phase === 'installing' || systemProxy.phase === 'enabling' || systemProxy.phase === 'restoring'
    const canToggle =
      !busy && systemProxy.phase !== 'unsupported' && (online || systemProxy.phase === 'active')
    this.tray.setContextMenu(
      Menu.buildFromTemplate([
        { label: `状态：${stateLabel}`, enabled: false },
        { label: `SOCKS5：${socks}`, enabled: false },
        ...(online && http ? [{ label: `HTTP：${http}`, enabled: false }] : []),
        {
          label: `系统代理：${systemProxyStatusText(systemProxy)}`,
          enabled: canToggle,
          click: () => {
            void this.proxy.setDesired(!systemProxy.desired).catch(() => undefined)
          },
        },
        { type: 'separator' },
        {
          label: '打开主窗口',
          click: () => this.showWindow(),
        },
        {
          label: online ? '断开连接' : '连接',
          click: () => {
            void (online ? this.manager.lock() : this.manager.unlock()).catch(() => undefined)
          },
          enabled: online || this.manager.identity() !== null,
        },
        {
          label: '复制 SOCKS5 地址',
          enabled: online,
          click: () => clipboard.writeText(socks),
        },
        {
          label: '复制 HTTP 地址',
          enabled: online && Boolean(http),
          click: () => clipboard.writeText(http),
        },
        { type: 'separator' },
        { label: '退出 tporter', click: () => this.quit() },
      ]),
    )
  }

  destroy(): void {
    this.tray?.destroy()
    this.tray = null
  }
}

function stateText(state: EngineStatus['state']): string {
  switch (state) {
    case 'online':
      return '已连接'
    case 'connecting':
    case 'enrolling':
      return '连接中'
    case 'unauthorized':
      return '需要重新绑定'
    case 'error':
      return '异常'
    case 'stopped':
      return '已停止'
    default:
      return '未连接'
  }
}
