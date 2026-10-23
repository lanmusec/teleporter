import path from 'node:path'
import { app, clipboard, Menu, nativeImage, Tray } from 'electron'
import type { EngineManager } from './engine-manager'
import type { EngineStatus } from '../shared/types'

export class TrayController {
  private tray: Tray | null = null
  private status: EngineStatus = { state: 'locked', traffic_up: 0, traffic_down: 0 }

  constructor(
    private readonly manager: EngineManager,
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
    this.update(this.status)
  }

  update(status: EngineStatus): void {
    this.status = status
    if (!this.tray) return
    const stateLabel = stateText(status.state)
    const online = status.state === 'online'
    const proxy = status.socks_addr || '未启动'
    this.tray.setToolTip(`tporter · ${stateLabel}${online ? ` · ${proxy}` : ''}`)
    this.tray.setContextMenu(
      Menu.buildFromTemplate([
        { label: `状态：${stateLabel}`, enabled: false },
        { label: `代理：${proxy}`, enabled: false },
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
          label: '复制代理地址',
          enabled: online,
          click: () => clipboard.writeText(proxy),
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
