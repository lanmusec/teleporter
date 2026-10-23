import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { app, BrowserWindow, clipboard, ipcMain, safeStorage, session } from 'electron'
import { autoUpdater } from 'electron-updater'
import { EngineManager } from './engine-manager'
import { SecureStore } from './secure-store'
import { SettingsStore } from './settings'
import { TrayController } from './tray'
import type { AppSettings, EngineEvent, InitState } from '../shared/types'

const startHidden = process.argv.includes('--hidden')
const gotLock = app.requestSingleInstanceLock()
if (!gotLock) {
  app.quit()
}

let win: BrowserWindow | null = null
let tray: TrayController | null = null
let manager: EngineManager | null = null
let quitting = false

const userData = app.getPath('userData')
const settingsStore = new SettingsStore(path.join(userData, 'settings.json'))
const secureStore = new SecureStore(path.join(userData, 'identity.bin'))
let settings: AppSettings = settingsStore.load()

function sendEvent(event: EngineEvent): void {
  if (win && !win.isDestroyed()) {
    win.webContents.send('engine:event', event)
  }
}

function installCSP(): void {
  const dev = !app.isPackaged
  const devOrigins = 'http://127.0.0.1:5173 http://localhost:5173 ws://127.0.0.1:5173 ws://localhost:5173'
  const policy = [
    "default-src 'self'",
    dev ? `script-src 'self' 'unsafe-inline' ${devOrigins}` : "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self' data:",
    "img-src 'self' data:",
    dev ? `connect-src 'self' ${devOrigins}` : "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join('; ')
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [policy],
      },
    })
  })
}

function createWindow(): void {
  win = new BrowserWindow({
    width: 1120,
    height: 760,
    minWidth: 940,
    minHeight: 620,
    show: false,
    backgroundColor: '#F2F6F1',
    title: 'Teleporter',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  })
  win.setMenuBarVisibility(false)
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  win.webContents.on('will-navigate', (event, url) => {
    const devURL = process.env.VITE_DEV_SERVER_URL
    if (!devURL || !url.startsWith(devURL)) event.preventDefault()
  })
  win.on('close', (event) => {
    if (!quitting && settings.closeToTray) {
      event.preventDefault()
      win?.hide()
    }
  })
  win.once('ready-to-show', () => {
    if (!startHidden) win?.show()
  })
  if (!app.isPackaged) {
    void win.loadURL(process.env.VITE_DEV_SERVER_URL ?? 'http://127.0.0.1:5173')
  } else {
    void win.loadFile(path.join(app.getAppPath(), 'dist', 'renderer', 'index.html'))
  }
}

function showWindow(): void {
  if (!win || win.isDestroyed()) {
    createWindow()
    return
  }
  if (win.isMinimized()) win.restore()
  win.show()
  win.focus()
}

function resolveEnginePath(): string {
  const name = process.platform === 'win32' ? 'teleporter-engine.exe' : 'teleporter-engine'
  if (process.env.TELEPORTER_ENGINE_PATH) return process.env.TELEPORTER_ENGINE_PATH
  if (app.isPackaged) return path.join(process.resourcesPath, 'engine', name)
  return path.resolve(app.getAppPath(), '..', '..', 'bin', name)
}

function applyAutoStart(enabled: boolean): void {
  if (process.platform === 'linux') {
    const dir = path.join(app.getPath('home'), '.config', 'autostart')
    const file = path.join(dir, 'teleporter.desktop')
    if (!enabled) {
      try {
        fs.unlinkSync(file)
      } catch {
        // absent
      }
      return
    }
    fs.mkdirSync(dir, { recursive: true })
    const exec = process.env.APPIMAGE || process.execPath
    const quoted = `"${exec.replace(/"/g, '\\"')}" --hidden`
    fs.writeFileSync(
      file,
      [
        '[Desktop Entry]',
        'Type=Application',
        'Name=Teleporter',
        `Exec=${quoted}`,
        'X-GNOME-Autostart-enabled=true',
        'Terminal=false',
        '',
      ].join('\n'),
      { mode: 0o644 },
    )
    return
  }
  app.setLoginItemSettings({ openAtLogin: enabled })
}

function validSocksListen(value: string): boolean {
  const host = value.startsWith('[') ? value.slice(1, value.indexOf(']')) : value.split(':')[0]
  if (!host) return false
  if (net.isIP(host) === 0) return false
  return host === '127.0.0.1' || host === '::1'
}

function registerIPC(): void {
  ipcMain.handle('app:init', (): InitState => {
    settings = settingsStore.load()
    const status = manager?.getStatus() ?? { state: 'stopped', traffic_up: 0, traffic_down: 0 }
    return {
      version: app.getVersion(),
      platform: process.platform,
      settings,
      status,
      identity: manager?.identity() ?? null,
      logs: manager?.getLogs() ?? [],
      encryptionAvailable: secureStore.available(),
    }
  })

  ipcMain.handle('engine:enroll', async (_event, input: unknown) => {
    if (!manager) throw new Error('engine manager not ready')
    const value = input as { center?: string; username?: string; password?: string; deviceName?: string }
    if (!value?.center || !value.username || !value.password || !value.deviceName) {
      throw new Error('请填写中心地址、用户名、密码与设备名')
    }
    const status = await manager.enroll({
      center: value.center.trim(),
      username: value.username,
      password: value.password,
      deviceName: value.deviceName.trim(),
    })
    settings = settingsStore.load()
    return status
  })

  ipcMain.handle('engine:unlock', async () => {
    const status = await requireManager().unlock()
    settings = settingsStore.load()
    return status
  })
  ipcMain.handle('engine:lock', async () => requireManager().lock())
  ipcMain.handle('engine:refresh', async () => requireManager().refresh())
  ipcMain.handle('engine:clear-identity', async () => requireManager().clearIdentity())
  ipcMain.handle('app:get-logs', () => manager?.getLogs() ?? [])

  ipcMain.handle('app:update-settings', async (_event, patch: unknown) => {
    settings = settingsStore.load()
    const next: AppSettings = { ...settings, ...(patch as Partial<AppSettings>) }
    if (!validSocksListen(next.socksListen)) {
      throw new Error('本地代理地址必须是 127.0.0.1:<port> 或 [::1]:<port>')
    }
    const restartNeeded =
      next.socksListen !== settings.socksListen ||
      next.preferredGateway !== settings.preferredGateway ||
      next.udpEnabled !== settings.udpEnabled
    settings = next
    settingsStore.save(next)
    applyAutoStart(next.autoStart)
    manager?.updateSettings(next)
    if (restartNeeded && manager) {
      try {
        await manager.restart()
      } catch (err) {
        sendEvent({ event: 'error', data: { message: `应用设置后重启 engine 失败：${String(err)}` } })
      }
    }
    return settings
  })

  ipcMain.handle('app:copy', (_event, text: unknown) => {
    clipboard.writeText(String(text ?? '').slice(0, 4096))
  })

  ipcMain.handle('app:quit', () => {
    app.quit()
  })
}

function requireManager(): EngineManager {
  if (!manager) throw new Error('engine manager not ready')
  return manager
}

function setupUpdater(): void {
  const updateURL = process.env.TELEPORTER_UPDATE_URL
  if (!app.isPackaged || !updateURL) return
  autoUpdater.setFeedURL({ provider: 'generic', url: updateURL })
  autoUpdater.autoDownload = true
  autoUpdater.autoInstallOnAppQuit = true
  autoUpdater.on('error', (err) => {
    sendEvent({ event: 'error', data: { message: `自动更新失败：${err.message}` } })
  })
  autoUpdater.on('update-downloaded', () => {
    quitting = true
    void manager?.stop().finally(() => autoUpdater.quitAndInstall())
  })
  autoUpdater.checkForUpdates().catch(() => undefined)
}

async function bootstrap(): Promise<void> {
  if (process.platform === 'linux' && process.env.TELEPORTER_PLAINTEXT_STORE === '1') {
    // 无系统密钥环的开发/CI 环境显式降级；生产环境不得设置该变量。
    safeStorage.setUsePlainTextEncryption(true)
  }
  applyAutoStart(settings.autoStart)
  manager = new EngineManager({
    userDataDir: userData,
    appVersion: app.getVersion(),
    enginePath: resolveEnginePath(),
    settings: settingsStore,
    secure: secureStore,
    onStatus: (status) => tray?.update(status),
    onEvent: (event) => sendEvent(event),
  })
  installCSP()
  createWindow()
  tray = new TrayController(manager, showWindow, () => app.quit())
  tray.create()
  tray.update(manager.getStatus())
  registerIPC()
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false))
  setupUpdater()
  try {
    await manager.start()
  } catch (err) {
    sendEvent({ event: 'error', data: { message: `engine 启动失败：${String(err)}` } })
  }
}

if (gotLock) {
  app.on('second-instance', () => showWindow())
  app.on('activate', () => showWindow())
}

app.on('before-quit', (event) => {
  if (quitting) return
  event.preventDefault()
  quitting = true
  void (manager?.stop() ?? Promise.resolve()).finally(() => {
    tray?.destroy()
    app.quit()
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !settings.closeToTray) app.quit()
})

if (gotLock) {
  void app.whenReady().then(bootstrap)
}
