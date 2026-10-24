import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { app, BrowserWindow, clipboard, ipcMain, powerMonitor, safeStorage, session } from 'electron'
import { autoUpdater } from 'electron-updater'
import { EngineManager } from './engine-manager'
import { SecureStore } from './secure-store'
import { SettingsStore } from './settings'
import { SystemProxyController } from './system-proxy/controller'
import { HelperClient } from './system-proxy/helper-client'
import { HelperInstaller } from './system-proxy/installer'
import { TrayController } from './tray'
import { deviceNameFromHostname } from '../shared/device-name'
import {
  normalizeLanguage,
  translate,
  type MessageKey,
  type MessageParams,
} from '../shared/i18n'
import type { AppSettings, EngineEvent, InitState, SystemProxyState } from '../shared/types'

const startHidden = process.argv.includes('--hidden')
const gotLock = app.requestSingleInstanceLock()
if (!gotLock) {
  app.quit()
}

let win: BrowserWindow | null = null
let tray: TrayController | null = null
let manager: EngineManager | null = null
let systemProxy: SystemProxyController | null = null
let quitting = false

const userData = app.getPath('userData')
const settingsStore = new SettingsStore(path.join(userData, 'settings.json'))
const secureStore = new SecureStore(path.join(userData, 'identity.bin'))
let settings: AppSettings = settingsStore.load()

function t(key: MessageKey, params?: MessageParams): string {
  return translate(settings.language, key, params)
}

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
    title: 'tporter',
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
  if (process.platform === 'win32') {
    // Windows 注销/关机不一定走 before-quit；抓住会话结束事件尽快恢复，
    // 时间不够时由 helper lease 和下次登录启动恢复兜底。
    const onSessionEnd = (): void => {
      void systemProxy?.prepareForQuit().catch(() => undefined)
    }
    win.on('query-session-end', onSessionEnd)
    win.on('session-end', onSessionEnd)
  }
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
  const name = process.platform === 'win32' ? 'tporter-engine.exe' : 'tporter-engine'
  if (process.env.TPORTER_ENGINE_PATH) return process.env.TPORTER_ENGINE_PATH
  if (app.isPackaged) return path.join(process.resourcesPath, 'engine', name)
  return path.resolve(app.getAppPath(), '..', 'bin', name)
}

function applyAutoStart(enabled: boolean): void {
  if (process.platform === 'linux') {
    const dir = path.join(app.getPath('home'), '.config', 'autostart')
    const file = path.join(dir, 'tporter.desktop')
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
        'Name=tporter',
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

function validLoopbackListen(value: string): boolean {
  if (typeof value !== 'string') return false
  const match = /^(127\.0\.0\.1|\[::1\]):(\d{1,5})$/.exec(value)
  if (!match) return false
  const port = Number(match[2])
  return port >= 1 && port <= 65535
}

function buildInitState(): InitState {
  settings = settingsStore.load()
  const status = manager?.getStatus() ?? { state: 'stopped', traffic_up: 0, traffic_down: 0 }
  return {
    version: app.getVersion(),
    platform: process.platform,
    defaultDeviceName: deviceNameFromHostname(os.hostname()),
    settings,
    status,
    identity: manager?.identity() ?? null,
    logs: manager?.getLogs() ?? [],
    encryptionAvailable: secureStore.available(),
    systemProxy: systemProxy?.getState() ?? { desired: false, phase: 'disabled' },
  }
}

function registerIPC(): void {
  ipcMain.handle('app:init', (): InitState => buildInitState())

  ipcMain.handle('app:logout', async (): Promise<InitState> => {
    const engine = requireManager()
    if (systemProxy) {
      try {
        const state = await withTimeout(systemProxy.logout(), 8000)
        if (state.phase === 'error' || state.phase === 'conflict') {
          engine.addAppLog('warn', t('main.logoutProxyWarning', { detail: state.message ?? state.phase }))
        }
      } catch (err) {
        // 超时/异常时仍继续退出；已断开 helper 的最后一道恢复由 helper lease 兜底。
        engine.addAppLog('warn', t('main.logoutProxyError', { detail: String(err) }))
      }
    }
    await engine.logout()
    return buildInitState()
  })

  ipcMain.handle('engine:enroll', async (_event, input: unknown) => {
    if (!manager) throw new Error(t('main.engineNotReady'))
    const value = input as { center?: string; username?: string; password?: string; deviceName?: string }
    if (!value?.center || !value.username || !value.password || !value.deviceName) {
      throw new Error(t('main.enrollMissing'))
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
  ipcMain.handle('app:get-logs', () => manager?.getLogs() ?? [])

  ipcMain.handle('app:update-settings', async (_event, patch: unknown) => {
    if (typeof patch !== 'object' || patch === null || Array.isArray(patch)) {
      throw new Error(t('main.invalidSettings'))
    }
    // systemProxyEnabled 是系统代理控制器的专用字段，禁止渲染进程绕过 helper 直接写入。
    const { systemProxyEnabled: _ignored, ...allowed } = patch as Record<string, unknown>
    settings = settingsStore.load()
    const requested = allowed as Partial<AppSettings>
    const next: AppSettings = {
      ...settings,
      ...requested,
      language: normalizeLanguage(requested.language ?? settings.language),
    }
    if (!validLoopbackListen(next.socksListen)) {
      throw new Error(translate(next.language, 'main.invalidSocks'))
    }
    if (!validLoopbackListen(next.httpListen)) {
      throw new Error(translate(next.language, 'main.invalidHttp'))
    }
    const restartNeeded =
      next.socksListen !== settings.socksListen ||
      next.httpListen !== settings.httpListen ||
      next.preferredGateway !== settings.preferredGateway ||
      next.udpEnabled !== settings.udpEnabled
    const languageChanged = next.language !== settings.language
    settings = next
    settingsStore.save(next)
    if (languageChanged) {
      tray?.setLanguage(next.language)
      systemProxy?.setLanguage(next.language)
    }
    applyAutoStart(next.autoStart)
    manager?.updateSettings(next)
    if (restartNeeded && manager) {
      try {
        await manager.restart()
      } catch (err) {
        sendEvent({ event: 'error', data: { message: t('main.engineRestartFailed', { detail: String(err) }) } })
      }
    }
    return settings
  })

  ipcMain.handle('app:set-system-proxy', async (_event, enabled: unknown): Promise<SystemProxyState> => {
    if (typeof enabled !== 'boolean') throw new Error(t('main.systemProxyBoolean'))
    return requireSystemProxy().setDesired(enabled)
  })

  ipcMain.handle('app:uninstall-system-proxy', async (): Promise<SystemProxyState> => {
    return requireSystemProxy().uninstall()
  })

  ipcMain.handle('app:copy', (_event, text: unknown) => {
    clipboard.writeText(String(text ?? '').slice(0, 4096))
  })

  ipcMain.handle('app:quit', () => {
    app.quit()
  })
}

function requireManager(): EngineManager {
  if (!manager) throw new Error(t('main.engineNotReady'))
  return manager
}

function requireSystemProxy(): SystemProxyController {
  if (!systemProxy) throw new Error(t('main.systemProxyNotReady'))
  return systemProxy
}

function setupPowerMonitor(): void {
  powerMonitor.on('lock-screen', () => {
    void systemProxy?.suspend('screenLocked').catch(() => undefined)
  })
  powerMonitor.on('unlock-screen', () => {
    void systemProxy?.resume().catch(() => undefined)
  })
  powerMonitor.on('suspend', () => {
    void systemProxy?.suspend('systemSleep').catch(() => undefined)
  })
  powerMonitor.on('resume', () => {
    void systemProxy?.resume().catch(() => undefined)
  })
  // 注销/关机路径没有 before-quit 保证；仍尽力同步恢复，helper lease 兜底。
  powerMonitor.on('shutdown', () => {
    void systemProxy?.prepareForQuit().catch(() => undefined)
  })
}

async function prepareShutdown(): Promise<void> {
  if (systemProxy) {
    try {
      await withTimeout(systemProxy.prepareForQuit(), 8000)
    } catch (err) {
      manager?.addAppLog('warn', t('main.quitProxyError', { detail: String(err) }))
    }
  }
  await manager?.stop()
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('timeout')), timeoutMs)
    timer.unref?.()
    promise.then(
      (value) => {
        clearTimeout(timer)
        resolve(value)
      },
      (err) => {
        clearTimeout(timer)
        reject(err)
      },
    )
  })
}

function setupUpdater(): void {
  const updateURL = process.env.TELEPORTER_UPDATE_URL
  if (!app.isPackaged || !updateURL) return
  autoUpdater.setFeedURL({ provider: 'generic', url: updateURL })
  autoUpdater.autoDownload = true
  autoUpdater.autoInstallOnAppQuit = true
  autoUpdater.on('error', (err) => {
    sendEvent({ event: 'error', data: { message: t('main.autoUpdateFailed', { detail: err.message }) } })
  })
  autoUpdater.on('update-downloaded', () => {
    quitting = true
    void prepareShutdown().finally(() => autoUpdater.quitAndInstall())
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
    onStatus: (status) => {
      tray?.update(status)
      void systemProxy?.syncEngine(status)
    },
    onEvent: (event) => sendEvent(event),
  })
  systemProxy = new SystemProxyController({
    settings: settingsStore,
    installer: new HelperInstaller({
      userDataDir: userData,
      appVersion: app.getVersion(),
      getLanguage: () => settings.language,
      log: (level, message) => manager?.addAppLog(level, message),
    }),
    createHelper: () => new HelperClient(),
    getEngineStatus: () => manager?.getStatus() ?? { state: 'stopped', traffic_up: 0, traffic_down: 0 },
    onState: (state) => {
      sendEvent({ event: 'system-proxy.changed', data: state })
      tray?.updateSystemProxy(state)
    },
    appVersion: app.getVersion(),
    getLanguage: () => settings.language,
    log: (level, message) => manager?.addAppLog(level, message),
  })
  installCSP()
  createWindow()
  tray = new TrayController(manager, systemProxy, showWindow, () => app.quit())
  tray.setLanguage(settings.language)
  tray.create()
  tray.update(manager.getStatus())
  tray.updateSystemProxy(systemProxy.getState())
  registerIPC()
  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false))
  setupUpdater()
  setupPowerMonitor()
  // 先恢复上次崩溃遗留的系统代理，再启动 engine；启动过程中不弹管理员授权。
  try {
    await systemProxy.init()
  } catch (err) {
    manager.addAppLog('error', t('main.proxyInitFailed', { detail: String(err) }))
  }
  try {
    await manager.start()
  } catch (err) {
    sendEvent({ event: 'error', data: { message: t('main.engineStartFailed', { detail: String(err) }) } })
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
  void prepareShutdown().finally(() => {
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
