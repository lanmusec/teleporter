import { spawn, spawnSync } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import net from 'node:net'
import { app } from 'electron'
import {
  DEFAULT_LANGUAGE,
  normalizeLanguage,
  translate,
  type Language,
  type MessageKey,
  type MessageParams,
} from '../../shared/i18n'

export interface TunHelperInstallation {
  endpoint: string
  token: string
}

export class TunInstallerError extends Error {
  constructor(
    readonly code: 'cancelled' | 'unavailable',
    message: string,
  ) {
    super(message)
    this.name = 'TunInstallerError'
  }
}

export interface TunInstallOptions {
  /** 忽略已安装实例，使用当前应用内置的二进制重新安装并重启服务。 */
  force?: boolean
}

export interface TunInstallerLike {
  /** 已安装时返回连接参数；不触发安装、提权或占用 helper 会话。 */
  connectInstalled(): Promise<TunHelperInstallation | null>
  isInstalled(): Promise<boolean>
  /** 已就绪时直接复用；否则请求一次管理员授权完成安装/重启。 */
  ensureInstalled(options?: TunInstallOptions): Promise<TunHelperInstallation>
  uninstall(): Promise<void>
}

interface Options {
  userDataDir: string
  appVersion: string
  getLanguage?: () => Language
  log?: (level: 'info' | 'warn' | 'error', message: string) => void
}

const DARWIN_SOCKET = '/var/run/io.lanmusec.teleporter.nethelper.sock'
const DARWIN_HELPER = '/Library/PrivilegedHelperTools/io.lanmusec.teleporter.nethelper'
const LINUX_SOCKET = '/run/tporter-nethelper.sock'
const LINUX_HELPER = '/usr/local/lib/tporter/tporter-net-helper'
const WINDOWS_PIPE = '\\\\.\\pipe\\tporter-net-helper'
const WINDOWS_SERVICE = 'TporterNetHelper'
/** ERROR_CANCELLED，用于把 UAC 取消与其他安装失败区分开。 */
const WINDOWS_UAC_CANCELLED = 1223

export class TunHelperInstaller implements TunInstallerLike {
  private readonly tokenFile: string

  constructor(private readonly opts: Options) {
    this.tokenFile = path.join(opts.userDataDir, 'tun-helper.token')
  }

  private log(level: 'info' | 'warn' | 'error', message: string): void {
    this.opts.log?.(level, message)
  }

  private text(key: MessageKey, params?: MessageParams): string {
    return translate(normalizeLanguage(this.opts.getLanguage?.() ?? DEFAULT_LANGUAGE), key, params)
  }

  private endpoint(): string {
    if (process.platform === 'darwin') return DARWIN_SOCKET
    if (process.platform === 'win32') return WINDOWS_PIPE
    return LINUX_SOCKET
  }

  private readToken(): string | null {
    try {
      const token = fs.readFileSync(this.tokenFile, 'utf8').trim()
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
    fs.mkdirSync(path.dirname(this.tokenFile), { recursive: true, mode: 0o700 })
    const token = crypto.randomBytes(32).toString('hex')
    fs.writeFileSync(this.tokenFile, token, { mode: 0o600 })
    return token
  }

  async isInstalled(): Promise<boolean> {
    if (process.platform === 'darwin') return fs.existsSync(DARWIN_HELPER)
    if (process.platform === 'linux') return fs.existsSync(LINUX_HELPER)
    if (process.platform === 'win32') {
      // ProgramData 对其他用户不可读，只能通过服务管理器判断。
      const result = await run('sc.exe', ['query', WINDOWS_SERVICE], 10000)
      return result.code === 0
    }
    return false
  }

  async connectInstalled(): Promise<TunHelperInstallation | null> {
    const token = this.readToken()
    if (!token) return null
    if (!(await this.isInstalled())) return null
    return { endpoint: this.endpoint(), token }
  }

  private sourceBinary(): string {
    const name = process.platform === 'win32' ? 'tporter-net-helper.exe' : 'tporter-net-helper'
    if (process.env.TPORTER_NETHELPER_PATH) return process.env.TPORTER_NETHELPER_PATH
    if (app.isPackaged) return path.join(process.resourcesPath, 'net-helper', name)
    return path.resolve(app.getAppPath(), '..', 'bin', name)
  }

  private sourceWintun(): string | null {
    if (process.platform !== 'win32') return null
    if (process.env.TPORTER_WINTUN_PATH) return process.env.TPORTER_WINTUN_PATH
    const candidates = app.isPackaged
      ? [path.join(process.resourcesPath, 'net-helper', 'wintun.dll')]
      : [
          path.resolve(app.getAppPath(), '..', 'bin', 'wintun.dll'),
          // fetch-wintun 的 staging 目录，便于未打包时直接安装。
          path.resolve(app.getAppPath(), 'resources', 'net-helper', 'wintun.dll'),
        ]
    return candidates.find((candidate) => fs.existsSync(candidate)) ?? null
  }

  async ensureInstalled(options: TunInstallOptions = {}): Promise<TunHelperInstallation> {
    const token = this.ensureToken()
    if (!options.force && (await this.isInstalled())) {
      const ready = await this.probeReady(1000)
      if (ready) return { endpoint: this.endpoint(), token }
    }
    const source = this.sourceBinary()
    if (!fs.existsSync(source)) {
      throw new Error(this.text('tun.installer.missingHelper', { source }))
    }
    this.log('info', `installing TUN net-helper from ${source}`)
    if (process.platform === 'darwin') {
      await this.installDarwin(source)
    } else if (process.platform === 'win32') {
      await this.installWindows(source)
    } else {
      await this.installLinux(source)
    }
    await this.waitReady()
    return { endpoint: this.endpoint(), token }
  }

  private async installDarwin(source: string): Promise<void> {
    const command = `${shellQuote(source)} install --token-file ${shellQuote(this.tokenFile)}`
    const script = `do shell script ${appleScriptString(command)} with administrator privileges`
    const result = await run('/usr/bin/osascript', ['-e', script], 300000)
    if (result.code !== 0) {
      const detail = (result.stderr || result.stdout).trim()
      if (/User canceled|-128/i.test(detail)) {
        throw new TunInstallerError('cancelled', this.text('tun.installer.cancelled'))
      }
      throw new Error(
        this.text('tun.installer.installFailed', { detail: detail || `osascript exit ${result.code}` }),
      )
    }
  }

  private async installLinux(source: string): Promise<void> {
    const pkexec = pkexecPath()
    if (!pkexec) throw new TunInstallerError('unavailable', this.text('tun.installer.pkexecMissing'))
    const result = await run(pkexec, [source, 'install', '--token-file', this.tokenFile], 300000)
    if (result.code !== 0) {
      if (result.code === 126 || result.code === 127) {
        throw new TunInstallerError('cancelled', this.text('tun.installer.cancelled'))
      }
      throw new Error(
        this.text('tun.installer.installFailed', {
          detail: (result.stderr || result.stdout).trim() || `pkexec exit ${result.code}`,
        }),
      )
    }
  }

  private async installWindows(source: string): Promise<void> {
    const staged = stageWindowsToken(this.tokenFile)
    try {
      const args = ['install', '--token-file', staged.tokenFile]
      const wintun = this.sourceWintun()
      if (wintun) args.push('--wintun', wintun)
      const result = await runElevatedWindows(source, args)
      if (result.code !== 0) {
        if (result.code === WINDOWS_UAC_CANCELLED) {
          throw new TunInstallerError('cancelled', this.text('tun.installer.cancelled'))
        }
        throw new Error(
          this.text('tun.installer.installFailed', {
            detail: (result.stderr || result.stdout).trim() || `exit ${result.code}`,
          }),
        )
      }
    } finally {
      staged.cleanup()
    }
  }

  private probeReady(timeoutMs: number): Promise<boolean> {
    const endpoint = this.endpoint()
    return new Promise<boolean>((resolve) => {
      const socket = net.createConnection({ path: endpoint })
      let settled = false
      const finish = (ready: boolean): void => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        socket.destroy()
        resolve(ready)
      }
      const timer = setTimeout(() => finish(false), timeoutMs)
      socket.once('connect', () => finish(true))
      socket.once('error', () => finish(false))
    })
  }

  private async waitReady(): Promise<void> {
    const deadline = Date.now() + 15000
    while (Date.now() < deadline) {
      if (await this.probeReady(1000)) return
      await sleep(200)
    }
    throw new Error(
      this.text('tun.installer.notReady', { detail: this.endpoint() }),
    )
  }

  async uninstall(): Promise<void> {
    if (!(await this.isInstalled())) return
    if (process.platform === 'darwin') {
      await this.uninstallDarwin()
    } else if (process.platform === 'win32') {
      await this.uninstallWindows()
    } else {
      await this.uninstallLinux()
    }
    const deadline = Date.now() + 15000
    while (Date.now() < deadline) {
      if (!(await this.isInstalled())) return
      await sleep(200)
    }
    throw new Error(this.text('tun.installer.uninstallFailed', { detail: this.endpoint() }))
  }

  private async uninstallDarwin(): Promise<void> {
    const binary = fs.existsSync(DARWIN_HELPER) ? DARWIN_HELPER : this.sourceBinary()
    const command = `${shellQuote(binary)} uninstall`
    const script = `do shell script ${appleScriptString(command)} with administrator privileges`
    const result = await run('/usr/bin/osascript', ['-e', script], 300000)
    if (result.code !== 0) {
      const detail = (result.stderr || result.stdout).trim()
      if (/User canceled|-128/i.test(detail)) {
        throw new TunInstallerError('cancelled', this.text('tun.installer.cancelledShort'))
      }
      throw new Error(
        this.text('tun.installer.uninstallFailed', { detail: detail || `osascript exit ${result.code}` }),
      )
    }
  }

  private async uninstallLinux(): Promise<void> {
    const pkexec = pkexecPath()
    if (!pkexec) throw new TunInstallerError('unavailable', this.text('tun.installer.pkexecMissing'))
    const binary = fs.existsSync(LINUX_HELPER) ? LINUX_HELPER : this.sourceBinary()
    const result = await run(pkexec, [binary, 'uninstall'], 300000)
    if (result.code !== 0) {
      if (result.code === 126 || result.code === 127) {
        throw new TunInstallerError('cancelled', this.text('tun.installer.cancelledShort'))
      }
      throw new Error(
        this.text('tun.installer.uninstallFailed', {
          detail: (result.stderr || result.stdout).trim() || `pkexec exit ${result.code}`,
        }),
      )
    }
  }

  private async uninstallWindows(): Promise<void> {
    const source = this.sourceBinary()
    if (!fs.existsSync(source)) {
      throw new Error(this.text('tun.installer.missingHelper', { source }))
    }
    const result = await runElevatedWindows(source, ['uninstall'])
    if (result.code !== 0) {
      if (result.code === WINDOWS_UAC_CANCELLED) {
        throw new TunInstallerError('cancelled', this.text('tun.installer.cancelledShort'))
      }
      throw new Error(
        this.text('tun.installer.uninstallFailed', {
          detail: (result.stderr || result.stdout).trim() || `exit ${result.code}`,
        }),
      )
    }
  }
}

function pkexecPath(): string | null {
  for (const candidate of ['/usr/bin/pkexec', '/bin/pkexec']) {
    if (fs.existsSync(candidate)) return candidate
  }
  return null
}

/**
 * Windows 可能由另一个管理员账户完成提权，该账户未必能读取当前用户的
 * AppData。复制一份仍归属于当前用户的 token，并只授予 Administrators
 * 读取权限，安装后立即删除。
 */
function stageWindowsToken(source: string): { tokenFile: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tporter-nethelper-'))
  const tokenFile = path.join(dir, 'token')
  fs.copyFileSync(source, tokenFile)
  fs.chmodSync(tokenFile, 0o600)
  const cleanup = (): void => {
    try {
      fs.rmSync(dir, { recursive: true, force: true })
    } catch {
      // 临时目录清理由系统兜底
    }
  }
  try {
    // SID 形式避免本地化账户名；失败时仍尝试安装，由 helper 报出具体原因。
    const grant = spawnSyncQuiet('icacls.exe', [
      tokenFile,
      '/grant',
      '*S-1-5-32-544:R',
    ])
    if (grant.code !== 0) {
      cleanup()
      throw new Error(grant.stderr || grant.stdout || 'icacls failed')
    }
  } catch (err) {
    cleanup()
    throw new Error(`stage token for elevation: ${String(err)}`)
  }
  return { tokenFile, cleanup }
}

interface ElevatedResult {
  code: number
  stdout: string
  stderr: string
}

function runElevatedWindows(
  executable: string,
  args: string[],
): Promise<ElevatedResult> {
  const root = process.env.SystemRoot || 'C:\\Windows'
  const powershell = path.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
  // Start-Process 只按空格拼接 ArgumentList，含空格的路径必须自带双引号。
  const quoted = args.map((arg) => `'"${arg.replace(/"/g, '\\"')}"'`).join(',')
  const script = [
    "$ErrorActionPreference = 'Stop'",
    'try {',
    `  $p = Start-Process -FilePath '${escapePowerShellString(executable)}' -ArgumentList ${quoted} -Verb RunAs -Wait -PassThru`,
    '  exit $p.ExitCode',
    '} catch {',
    '  $code = 1',
    '  $inner = $_.Exception',
    '  if ($inner.InnerException) { $inner = $inner.InnerException }',
    '  if ($inner.NativeErrorCode -eq 1223 -or $_.Exception.HResult -eq -2147023673) { $code = 1223 }',
    '  [Console]::Error.WriteLine($_.Exception.Message)',
    '  exit $code',
    '}',
  ].join('\n')
  return run(powershell, ['-NoProfile', '-NonInteractive', '-Command', script], 300000)
}

function run(
  command: string,
  args: string[],
  timeoutMs: number,
): Promise<ElevatedResult> {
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

function spawnSyncQuiet(command: string, args: string[]): ElevatedResult {
  try {
    const result = spawnSync(command, args, {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 15000,
    })
    return {
      code: result.status ?? -1,
      stdout: result.stdout ?? '',
      stderr: result.stderr ?? '',
    }
  } catch (err) {
    return { code: -1, stdout: '', stderr: String(err) }
  }
}

function escapePowerShellString(value: string): string {
  return value.replace(/'/g, "''")
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function appleScriptString(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
