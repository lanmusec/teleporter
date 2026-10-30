import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { app, BrowserWindow, clipboard, ipcMain, screen, session } from 'electron'
import { autoUpdater } from 'electron-updater'
import { EngineManager } from './engine-manager'
import { FileLog } from './file-log'
import { HelperManager } from './helper/helper-manager'
import { SecureStore } from './secure-store'
import { SettingsStore } from './settings'
import { TrayController } from './tray'
import { deviceNameFromHostname } from '../shared/device-name'
import { normalizeLanguage, translate, type MessageKey, type MessageParams } from '../shared/i18n'
import { MAX_AUTO_RECONNECT_ATTEMPTS } from '../shared/types'
import type {
  AppSettings,
  EngineEvent,
  InitState,
  EnrollInput,
  HelperState,
} from '../shared/types'

const startHidden = process.argv.includes('--hidden')
const gotLock = app.requestSingleInstanceLock()
if (!gotLock) app.quit()

let win: BrowserWindow | null = null
let tray: TrayController | null = null
let manager: EngineManager | null = null
let helper: HelperManager | null = null
let quitting = false
let shutdownComplete = false

const userData = app.getPath('userData')
const settingsStore = new SettingsStore(path.join(userData, 'settings.json'))
const secureStore = new SecureStore(path.join(userData, 'identity.bin'))
const fileLog = new FileLog(userData)
let settings: AppSettings = settingsStore.load()

function t(key: MessageKey, params?: MessageParams): string {
  return translate(settings.language, key, params)
}

function sendEvent(event: EngineEvent): void {
  if (win && !win.isDestroyed()) win.webContents.send('engine:event', event)
}

function log(level: 'info' | 'warn' | 'error', message: string): void {
  const line = `[${level}] ${message}`
  if (level === 'error') console.error(line)
  else if (level === 'warn') console.warn(line)
  else console.log(line)
  // Once the manager exists it owns both the in-memory log and the file sink;
  // writing here as well would duplicate every app entry in app.log.
  if (manager) manager.addAppLog(level, message)
  else fileLog.write(level, message)
}

function resolveEnginePath(): string {
  const name = process.platform === 'win32' ? 'tporter-engine.exe' : 'tporter-engine'
  if (process.env.TPORTER_ENGINE_PATH) return process.env.TPORTER_ENGINE_PATH
  if (app.isPackaged) return path.join(process.resourcesPath, 'engine', name)
  const packageRoot = app.getAppPath()
  return path.resolve(packageRoot, '..', '..', 'bin', name)
}

function resolveHelperPath(): string {
  const name = process.platform === 'win32' ? 'tporter-net-helper.exe' : 'tporter-net-helper'
  if (process.env.TPORTER_NETHELPER_PATH) return process.env.TPORTER_NETHELPER_PATH
  if (app.isPackaged) return path.join(process.resourcesPath, 'net-helper', name)
  return path.resolve(app.getAppPath(), '..', '..', 'bin', name)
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
  const { width: areaWidth, height: areaHeight } = screen.getPrimaryDisplay().workAreaSize
  win = new BrowserWindow({
    width: Math.min(1120, areaWidth),
    height: Math.min(760, areaHeight),
    minWidth: Math.min(720, areaWidth),
    minHeight: Math.min(440, areaHeight),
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
      const target = win
      if (!target || target.isDestroyed()) return
      // Hiding a macOS fullscreen window leaves a black screen; leave the
      // fullscreen space first, then hide.
      if (target.isFullScreen()) {
        target.once('leave-full-screen', () => {
          if (!quitting && !target.isDestroyed()) target.hide()
        })
        target.setFullScreen(false)
        return
      }
      target.hide()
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
  if (!app.isPackaged) return
  const current = app.getLoginItemSettings()
  if (current.openAtLogin === enabled) return
  app.setLoginItemSettings({ openAtLogin: enabled })
}

async function buildInitState(): Promise<InitState> {
  settings = settingsStore.load()
  const status = manager?.getStatus() ?? { state: 'stopped', traffic_up: 0, traffic_down: 0 }
  return {
    version: app.getVersion(),
    platform: process.platform,
    defaultDeviceName: deviceNameFromHostname(os.hostname()),
    settings,
    status,
    reconnect: manager?.getReconnect() ?? {
      phase: 'idle',
      attempt: 0,
      maxAttempts: MAX_AUTO_RECONNECT_ATTEMPTS,
    },
    identity: manager?.identity() ?? null,
    logs: manager?.getLogs() ?? [],
    encryptionAvailable: await secureStore.available(),
    secureStorageDegraded: secureStore.isDegraded(),
    helper: helper?.getState() ?? { phase: 'unsupported' },
  }
}

function broadcastHelper(state: HelperState): void {
  sendEvent({ event: 'helper.changed', data: state })
}

async function ensureHelper(force: boolean): Promise<HelperState> {
  if (!helper) return { phase: 'unsupported' }
  const state = await helper.ensure(force)
  broadcastHelper(state)
  if (state.phase === 'ready' && manager) {
    manager.setHelper(helper.connection())
    if (manager.isSignedIn()) {
      try {
        await manager.restart()
      } catch (err) {
        manager.addAppLog('warn', `engine restart with net-helper failed: ${String(err)}`)
      }
    }
  }
  return state
}

function registerIPC(): void {
  ipcMain.handle('app:init', (): Promise<InitState> => buildInitState())

  ipcMain.handle('engine:enroll', async (_event, input: unknown) => {
    if (!manager) throw new Error(t('app.loading'))
    const value = input as Partial<EnrollInput>
    if (!value?.center || !value.username || !value.password) {
      throw new Error(t('bind.centerRequired'))
    }
    const status = await manager.enroll({
      center: value.center.trim(),
      username: value.username,
      password: value.password,
      deviceName: deviceNameFromHostname(os.hostname()),
    })
    // First bind: request helper privileges after the identity exists.
    void ensureHelper(false)
    return status
  })

  ipcMain.handle('engine:unlock', async () => {
    if (!manager) throw new Error(t('app.loading'))
    const state = await helper?.ensure(false)
    if (state) {
      broadcastHelper(state)
      manager.setHelper(helper?.connection() ?? null)
    }
    return manager.unlock()
  })

  ipcMain.handle('engine:lock', async () => {
    if (!manager) throw new Error(t('app.loading'))
    return manager.lock()
  })

  ipcMain.handle('engine:refresh', async () => {
    if (!manager) throw new Error(t('app.loading'))
    return manager.refresh()
  })

  ipcMain.handle('engine:cancel', async () => {
    if (!manager) throw new Error(t('app.loading'))
    return manager.cancel()
  })

  ipcMain.handle('app:logout', async (): Promise<InitState> => {
    if (manager) await manager.logout()
    return buildInitState()
  })

  ipcMain.handle('app:get-logs', () => manager?.getLogs() ?? [])

  ipcMain.handle('app:update-settings', async (_event, patch: unknown): Promise<AppSettings> => {
    if (typeof patch !== 'object' || patch === null || Array.isArray(patch)) {
      throw new Error(t('settings.title'))
    }
    const requested = patch as Partial<AppSettings>
    const next: AppSettings = {
      ...settings,
      ...requested,
      language: normalizeLanguage(requested.language ?? settings.language),
      center: typeof requested.center === 'string' ? requested.center.trim() : settings.center,
      deviceName: deviceNameFromHostname(os.hostname()),
      autoStart: typeof requested.autoStart === 'boolean' ? requested.autoStart : settings.autoStart,
      closeToTray:
        typeof requested.closeToTray === 'boolean' ? requested.closeToTray : settings.closeToTray,
      relayOnly: typeof requested.relayOnly === 'boolean' ? requested.relayOnly : settings.relayOnly,
    }
    const languageChanged = next.language !== settings.language
    const relayOnlyChanged = next.relayOnly !== settings.relayOnly
    settings = next
    settingsStore.save(next)
    manager?.updateSettings(next)
    applyAutoStart(next.autoStart)
    if (languageChanged) tray?.setLanguage(next.language)
    if (relayOnlyChanged && manager) {
      try {
        await manager.restart()
      } catch (err) {
        manager.addAppLog('warn', `engine restart after relay-only change failed: ${String(err)}`)
      }
    }
    return settings
  })

  ipcMain.handle('app:repair-helper', async (): Promise<HelperState> => ensureHelper(true))

  ipcMain.handle('app:quit', () => {
    app.quit()
  })

  ipcMain.handle('app:copy', (_event, text: unknown) => {
    if (typeof text !== 'string' || text.length > 4096) throw new Error('invalid copy text')
    clipboard.writeText(text)
  })
}

async function bootstrap(): Promise<void> {
  installCSP()
  applyAutoStart(settings.autoStart)
  const storageAvailable = await secureStore.available()
  const storageBackend = secureStore.backend()
  log(
    'info',
    `app starting version=${app.getVersion()} packaged=${app.isPackaged} platform=${process.platform} safeStorage=${storageAvailable} backend=${storageBackend}`,
  )
  if (storageAvailable && secureStore.isDegraded()) {
    log(
      'warn',
      'safeStorage backend basic_text: the device key is protected by file permissions only; install and unlock a desktop keyring for OS-level encryption',
    )
  }

  helper = new HelperManager({
    userDataDir: userData,
    appVersion: app.getVersion(),
    helperPath: resolveHelperPath(),
    isPackaged: app.isPackaged,
    log,
    logFile: path.join(userData, 'nethelper.log'),
  })
  await helper.init()

  manager = new EngineManager({
    userDataDir: userData,
    appVersion: app.getVersion(),
    enginePath: resolveEnginePath(),
    settings: settingsStore,
    secure: secureStore,
    getHelper: () => helper?.connection() ?? null,
    getHelperState: () => helper?.getState() ?? { phase: 'unsupported' },
    onStatus: (status) => {
      tray?.update(status)
    },
    onEvent: (event) => {
      sendEvent(event)
      if (event.event === 'helper.changed') return
    },
    onLog: (entry) => {
      fileLog.write(entry.level, entry.message, entry.at)
    },
  })
  manager.setHelper(helper.connection())
  manager.onStatus = (status) => tray?.update(status)
  await manager.init()
  await manager.requireLoginOnStartup()

  registerIPC()
  createWindow()

  tray = new TrayController(manager, showWindow, () => app.quit(), settings.language)
  tray.create()
  tray.update(manager.getStatus())

  helper.onState = (state) => {
    broadcastHelper(state)
    tray?.updateHelper(state)
  }

  try {
    await manager.start()
  } catch (err) {
    log('error', `engine start failed: ${String(err)}`)
  }

  const signedIn = manager.isSignedIn()
  log(
    'info',
    `engine bootstrap state=${manager.getStatus().state} identity=${manager.hasIdentity()} signedIn=${signedIn} helper=${helper.getState().phase}`,
  )
  if (signedIn && helper.getState().phase !== 'ready') {
    log('info', 'starting net-helper after identity load')
    void ensureHelper(false).catch((err) => log('warn', `net-helper startup failed: ${String(err)}`))
  } else if (!signedIn) {
    log('info', 'net-helper auto-start skipped: no signed-in identity')
  }

  app.on('second-instance', () => showWindow())
  app.on('activate', () => showWindow())
}

app.whenReady().then(bootstrap).catch((err) => {
  log('error', `app bootstrap failed: ${String(err)}`)
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && !settings.closeToTray) app.quit()
})

app.on('before-quit', (event) => {
  if (shutdownComplete) return
  event.preventDefault()
  quitting = true
  void (manager?.stop() ?? Promise.resolve()).finally(() => {
    shutdownComplete = true
    app.quit()
  })
})

if (app.isPackaged) {
  setTimeout(() => {
    void autoUpdater.checkForUpdatesAndNotify().catch(() => undefined)
  }, 15000)
}
