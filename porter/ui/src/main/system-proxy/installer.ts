import { spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { app } from 'electron'
import { HelperClient, HelperClientError } from './helper-client'
import {
  DEFAULT_LANGUAGE,
  normalizeLanguage,
  translate,
  type Language,
  type MessageKey,
  type MessageParams,
} from '../../shared/i18n'

export interface HelperInstallation {
  endpoint: string
  token: string
}

export interface HelperInstallerLike {
  /** 仅连接已安装/已在运行的 helper，不触发安装或提权。 */
  connectInstalled(): Promise<HelperInstallation | null>
  /** 首次启用时安装；macOS 会弹出一次管理员授权。 */
  ensureInstalled(): Promise<HelperInstallation>
  uninstall(): Promise<void>
}

interface Options {
  userDataDir: string
  appVersion: string
  getLanguage?: () => Language
  log?: (level: 'info' | 'warn' | 'error', message: string) => void
}

const DARWIN_SOCKET = '/var/run/io.lanmusec.teleporter.helper.sock'
const DARWIN_HELPER = '/Library/PrivilegedHelperTools/io.lanmusec.teleporter.helper'
const DARWIN_STATE = '/var/db/io.lanmusec.teleporter.helper'
const SYSTEMD_UNIT = 'tporter-helper.service'

interface ProbeResult {
  installation: HelperInstallation | null
  error?: HelperClientError
}

export class HelperInstaller implements HelperInstallerLike {
  private readonly tokenFile: string

  constructor(private readonly opts: Options) {
    this.tokenFile = path.join(opts.userDataDir, 'helper.token')
  }

  private log(level: 'info' | 'warn' | 'error', message: string): void {
    this.opts.log?.(level, message)
  }

  private text(key: MessageKey, params?: MessageParams): string {
    return translate(normalizeLanguage(this.opts.getLanguage?.() ?? DEFAULT_LANGUAGE), key, params)
  }

  async connectInstalled(): Promise<HelperInstallation | null> {
    const token = this.readToken()
    if (!token) return null
    const endpoint = this.installedEndpoint()
    if (!endpoint) return null
    return { endpoint, token }
  }

  private readToken(): string | null {
    try {
      const token = fs.readFileSync(this.tokenFile, 'utf8')
      return token.length >= 32 ? token : null
    } catch {
      return null
    }
  }

  private ensureToken(): string {
    const existing = this.readToken()
    if (existing) {
      try {
        fs.chmodSync(this.tokenFile, 0o600)
      } catch {
        // 仅尽力收紧权限
      }
      return existing
    }
    const dir = path.dirname(this.tokenFile)
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    const token = crypto.randomBytes(32).toString('hex')
    fs.writeFileSync(this.tokenFile, token, { mode: 0o600 })
    return token
  }

  private installedEndpoint(): string | null {
    if (process.platform === 'darwin') {
      return fs.existsSync(DARWIN_SOCKET) ? DARWIN_SOCKET : null
    }
    const info = this.readEndpointInfo()
    if (info) return info
    if (process.platform === 'linux') {
      const runtime = process.env.XDG_RUNTIME_DIR || this.stateDir()
      const candidate = path.join(runtime, 'tporter-helper.sock')
      if (fs.existsSync(candidate)) return candidate
    }
    return null
  }

  private readEndpointInfo(): string | null {
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(this.stateDir(), 'endpoint.json'), 'utf8')) as {
        endpoint?: unknown
      }
      return typeof raw.endpoint === 'string' && raw.endpoint.length > 0 ? raw.endpoint : null
    } catch {
      return null
    }
  }

  private readEndpointPID(): number | null {
    try {
      const raw = JSON.parse(fs.readFileSync(path.join(this.stateDir(), 'endpoint.json'), 'utf8')) as {
        pid?: unknown
      }
      return typeof raw.pid === 'number' && Number.isInteger(raw.pid) && raw.pid > 0 ? raw.pid : null
    } catch {
      return null
    }
  }

  private stateDir(): string {
    if (process.platform === 'darwin') return DARWIN_STATE
    const base =
      process.platform === 'win32'
        ? process.env.APPDATA || path.join(os.homedir(), 'AppData', 'Roaming')
        : process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config')
    return path.join(base, 'tporter', 'helper')
  }

  private sourceBinary(): string {
    const name = process.platform === 'win32' ? 'tporter-helper.exe' : 'tporter-helper'
    if (process.env.TPORTER_HELPER_PATH) return process.env.TPORTER_HELPER_PATH
    if (app.isPackaged) return path.join(process.resourcesPath, 'helper', name)
    return path.resolve(app.getAppPath(), '..', 'bin', name)
  }

  private async probe(): Promise<ProbeResult> {
    const installation = await this.connectInstalled()
    if (!installation) return { installation: null }
    const client = new HelperClient()
    try {
      await client.connect(installation.endpoint, installation.token, this.opts.appVersion, 4000)
      return { installation }
    } catch (err) {
      return {
        installation: null,
        error: err instanceof HelperClientError ? err : undefined,
      }
    } finally {
      client.close()
    }
  }

  async ensureInstalled(): Promise<HelperInstallation> {
    this.ensureToken()
    if (process.platform === 'darwin') return this.ensureDarwin()
    return this.ensurePerUser()
  }

  private async ensureDarwin(): Promise<HelperInstallation> {
    const existing = await this.probe()
    if (existing.installation) return existing.installation
    if (existing.error?.code === 'busy') {
      throw new Error(this.text('installer.busy'))
    }
    const source = this.sourceBinary()
    if (!fs.existsSync(source)) {
      throw new Error(this.text('installer.missingHelper', { source }))
    }
    this.log('info', `installing macOS system proxy helper from ${source}`)
    const command = `${shellQuote(source)} install --token-file ${shellQuote(this.tokenFile)}`
    const script = `do shell script ${appleScriptString(command)} with administrator privileges`
    const result = await run('/usr/bin/osascript', ['-e', script], 300000)
    if (result.code !== 0) {
      const detail = (result.stderr || result.stdout).trim()
      if (/User canceled|-128/i.test(detail)) {
        throw new Error(this.text('installer.adminCancelled'))
      }
      throw new Error(this.text('installer.installFailed', { detail: detail || `osascript exit ${result.code}` }))
    }
    return this.waitReady()
  }

  private perUserBinary(): string {
    if (process.platform === 'win32') {
      const base = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local')
      return path.join(base, 'tporter', 'helper', 'tporter-helper.exe')
    }
    return path.join(os.homedir(), '.local', 'lib', 'tporter', 'tporter-helper')
  }

  private async ensurePerUser(): Promise<HelperInstallation> {
    const source = this.sourceBinary()
    if (!fs.existsSync(source)) {
      throw new Error(this.text('installer.missingHelper', { source }))
    }
    const dest = this.perUserBinary()
    if (!sameFileContents(source, dest)) {
      fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o700 })
      fs.copyFileSync(source, dest)
      if (process.platform !== 'win32') fs.chmodSync(dest, 0o755)
      this.log('info', `installed system proxy helper: ${dest}`)
    }

    const existing = await this.probe()
    if (existing.installation) {
      await this.ensureAutostart(dest)
      return existing.installation
    }

    let startedBySystemd = false
    if (process.platform === 'linux') {
      startedBySystemd = await this.startSystemd(true)
    }
    if (!startedBySystemd) {
      await this.registerAutostart(dest)
      this.startDetached(dest)
    }
    try {
      return await this.waitReady()
    } catch (err) {
      if (!startedBySystemd) throw err
      // systemd 用户服务可能缺少会话 D-Bus / XDG_RUNTIME_DIR；退回应用直接拉起。
      this.log('warn', `systemd 启动系统代理组件失败，改为直接启动：${String(err)}`)
      await run('systemctl', ['--user', 'disable', '--now', SYSTEMD_UNIT], 15000)
      await this.registerAutostart(dest)
      this.startDetached(dest)
      return this.waitReady()
    }
  }

  private async ensureAutostart(binary: string): Promise<void> {
    if (process.platform === 'linux' && (await this.systemdAvailable())) {
      // 已在运行的 helper 可能是应用直接拉起的；只登记开机启动，不重复拉起。
      if (!(await this.startSystemd(false))) await this.registerAutostart(binary)
      return
    }
    await this.registerAutostart(binary)
  }

  private helperArgs(): string[] {
    return ['run', '--state-dir', this.stateDir(), '--token-file', this.tokenFile, '--log-level', 'info']
  }

  private startDetached(binary: string): void {
    const child = spawn(binary, this.helperArgs(), {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    })
    child.on('error', (err) => this.log('error', `启动系统代理组件失败：${err.message}`))
    child.unref()
  }

  private systemdUnitPath(): string {
    const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config')
    return path.join(base, 'systemd', 'user', SYSTEMD_UNIT)
  }

  private autostartPath(): string {
    const base = process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config')
    return path.join(base, 'autostart', 'tporter-helper.desktop')
  }

  private async startSystemd(startNow: boolean): Promise<boolean> {
    const unitPath = this.systemdUnitPath()
    const exec = `"${systemdQuote(this.perUserBinary())}" ${this.helperArgs()
      .map((arg) => `"${systemdQuote(arg)}"`)
      .join(' ')}`
    const unit = [
      '[Unit]',
      'Description=tporter system proxy helper',
      'After=graphical-session.target',
      '',
      '[Service]',
      'Type=simple',
      `ExecStart=${exec}`,
      'Restart=on-failure',
      'RestartSec=3',
      '',
      '[Install]',
      'WantedBy=default.target',
      '',
    ].join('\n')
    try {
      fs.mkdirSync(path.dirname(unitPath), { recursive: true, mode: 0o700 })
      fs.writeFileSync(unitPath, unit, { mode: 0o644 })
    } catch (err) {
      this.log('warn', `写入 systemd 用户服务失败：${String(err)}`)
      return false
    }
    const reload = await run('systemctl', ['--user', 'daemon-reload'], 15000)
    const enableArgs = startNow
      ? ['--user', 'enable', '--now', SYSTEMD_UNIT]
      : ['--user', 'enable', SYSTEMD_UNIT]
    const enabled = reload.code === 0 ? await run('systemctl', enableArgs, 20000) : reload
    if (enabled.code !== 0) {
      this.log(
        'warn',
        `systemd 用户服务不可用，改用用户级自启动：${(enabled.stderr || reload.stderr || '').trim()}`,
      )
      try {
        fs.unlinkSync(unitPath)
      } catch {
        // absent
      }
      return false
    }
    return true
  }

  private async registerAutostart(binary: string): Promise<void> {
    if (process.platform === 'win32') {
      const command = [windowsQuote(binary), ...this.helperArgs().map((arg) => windowsQuote(arg))].join(' ')
      const result = await run(
        'reg.exe',
        [
          'add',
          'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run',
          '/v',
          'tporter-helper',
          '/t',
          'REG_SZ',
          '/d',
          command,
          '/f',
        ],
        15000,
      )
      if (result.code !== 0) {
        throw new Error(
          this.text('installer.autostartFailed', { detail: (result.stderr || result.stdout).trim() }),
        )
      }
      return
    }

    const file = this.autostartPath()
    const exec = [binary, ...this.helperArgs()].map((arg) => desktopQuote(arg)).join(' ')
    const content = [
      '[Desktop Entry]',
      'Type=Application',
      'Name=tporter system proxy helper',
      `Exec=${exec}`,
      'NoDisplay=true',
      'Terminal=false',
      'X-GNOME-Autostart-enabled=true',
      '',
    ].join('\n')
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 })
    fs.writeFileSync(file, content, { mode: 0o644 })
  }

  private async systemdAvailable(): Promise<boolean> {
    const result = await run('systemctl', ['--user', 'show-environment'], 5000)
    return result.code === 0
  }

  private async waitReady(): Promise<HelperInstallation> {
    const deadline = Date.now() + 12000
    let lastError: string | undefined
    while (Date.now() < deadline) {
      const probe = await this.probe()
      if (probe.installation) return probe.installation
      if (probe.error?.code === 'busy') {
        throw new Error(this.text('installer.busy'))
      }
      lastError = probe.error?.message
      await sleep(200)
    }
    throw new Error(
      this.text('installer.notReady', { detail: lastError ?? this.text('installer.noEndpoint') }),
    )
  }

  async uninstall(): Promise<void> {
    if (process.platform === 'darwin') {
      if (!fs.existsSync(DARWIN_HELPER)) return
      const script = `do shell script ${appleScriptString(`${shellQuote(DARWIN_HELPER)} uninstall`)} with administrator privileges`
      const result = await run('/usr/bin/osascript', ['-e', script], 300000)
      if (result.code !== 0) {
        const detail = (result.stderr || result.stdout).trim()
        if (/User canceled|-128/i.test(detail)) throw new Error(this.text('installer.adminCancelledShort'))
        throw new Error(this.text('installer.uninstallFailed', { detail: detail || `osascript exit ${result.code}` }))
      }
      return
    }

    if (process.platform === 'win32') {
      const result = await run(
        'reg.exe',
        ['delete', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', 'tporter-helper', '/f'],
        15000,
      )
      if (result.code !== 0 && !/unable to find|找不到/i.test(result.stderr + result.stdout)) {
        this.log('warn', `移除自启动项失败：${(result.stderr || result.stdout).trim()}`)
      }
    } else {
      await run('systemctl', ['--user', 'disable', '--now', SYSTEMD_UNIT], 15000)
      for (const file of [this.systemdUnitPath(), this.autostartPath()]) {
        try {
          fs.unlinkSync(file)
        } catch {
          // absent
        }
      }
      await run('systemctl', ['--user', 'daemon-reload'], 10000)
    }

    const pid = this.readEndpointPID()
    if (pid) {
      try {
        if (process.platform === 'win32') {
          await run('taskkill', ['/PID', String(pid), '/F'], 10000)
        } else {
          process.kill(pid, 'SIGTERM')
        }
      } catch {
        // already exited
      }
      await sleep(1500)
    }

    if (fs.existsSync(path.join(this.stateDir(), 'state.json'))) {
      throw new Error(this.text('installer.stillActive'))
    }
    fs.rmSync(path.join(this.stateDir(), 'endpoint.json'), { force: true })
    fs.rmSync(this.perUserBinary(), { force: true })
  }
}

function sameFileContents(a: string, b: string): boolean {
  try {
    if (fs.statSync(a).size !== fs.statSync(b).size) return false
    const hash = (file: string): string => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
    return hash(a) === hash(b)
  } catch {
    return false
  }
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function appleScriptString(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

function systemdQuote(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
}

function desktopQuote(value: string): string {
  const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/`/g, '\\`').replace(/\$/g, '\\$')
  return `"${escaped}"`
}

function windowsQuote(value: string): string {
  if (!/[\s"]/.test(value)) return value
  return `"${value.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`
}

interface RunResult {
  code: number
  stdout: string
  stderr: string
}

function run(command: string, args: string[], timeoutMs: number): Promise<RunResult> {
  return new Promise((resolve) => {
    let settled = false
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      if (settled) return
      settled = true
      child.kill()
      resolve({ code: -1, stdout, stderr: `${stderr}\n${command} 超时` })
    }, timeoutMs)
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString()
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString()
    })
    child.on('error', (err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ code: -1, stdout, stderr: err.message })
    })
    child.on('exit', (code) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve({ code: code ?? -1, stdout, stderr })
    })
  })
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
