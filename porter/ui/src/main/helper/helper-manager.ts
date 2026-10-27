import { spawn, type ChildProcess } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { FrameDecoder, encodeFrame } from '../../ipc/frame'
import { classifyMessage, makeRequest } from '../../ipc/protocol'
import type { HelperState } from '../../shared/types'

export interface HelperConnection {
  endpoint: string
  tokenFile: string
}

interface Options {
  userDataDir: string
  appVersion: string
  helperPath: string
  isPackaged?: boolean
  log: (level: 'info' | 'warn' | 'error', message: string) => void
  logFile: string
}

export interface HelperHello {
  version?: string
  platform?: string
  protocol_version: string
}

// The macOS/Linux authorization dialog needs time for the user to enter an
// administrator password; the Windows UAC prompt and service startup need the
// same tolerance.
const START_TIMEOUT_MS = 120000
const PROBE_TIMEOUT_MS = 1200

export function windowsProgramData(): string {
  return process.env.ProgramData || 'C:\\ProgramData'
}

export function windowsHelperRoot(): string {
  return path.join(windowsProgramData(), 'tporter', 'net-helper')
}

export function windowsControlPipe(): string {
  return '\\\\.\\pipe\\tporter-nethelper-control'
}

export function windowsTokenFile(): string {
  return path.join(windowsHelperRoot(), 'token')
}

export function windowsServiceLogFile(): string {
  return path.join(windowsHelperRoot(), 'nethelper.log')
}

/**
 * Windows packaged builds require the installed service to run the same
 * version as the app; development builds accept any protocol-compatible helper
 * so a locally built binary can be used.
 */
export function helperVersionMatches(
  helperVersion: string | undefined,
  appVersion: string,
  packaged: boolean,
  platform: NodeJS.Platform,
): boolean {
  if (platform !== 'win32' || !packaged) return true
  return helperVersion === appVersion
}

function psQuote(value: string): string {
  return `'${value.replace(/'/g, "''")}'`
}

/** Builds the elevated PowerShell command that installs/repairs the service. */
export function windowsInstallScript(helperPath: string, userSID: string): string {
  const args = ['install-service', '--allow-sid', userSID].map(psQuote).join(', ')
  return [
    `$p = Start-Process -FilePath ${psQuote(helperPath)} -ArgumentList @(${args}) -Verb RunAs -Wait -PassThru -WindowStyle Hidden`,
    'exit $p.ExitCode',
  ].join('; ')
}

function runPowerShell(script: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
      { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8')
    })
    child.stderr?.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8')
    })
    child.once('error', reject)
    child.once('exit', (code) => {
      if (code === 0) {
        resolve(stdout.trim())
        return
      }
      reject(new Error(stderr.trim() || stdout.trim() || `powershell exited ${code}`))
    })
  })
}

export async function currentUserSID(): Promise<string> {
  const sid = await runPowerShell('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value')
  if (!/^S-1-5-[0-9-]+$/.test(sid)) {
    throw new Error(`unexpected current user SID: ${sid}`)
  }
  return sid
}

/**
 * Performs the helper hello handshake. A bare TCP/UDS connect is not enough on
 * Windows: the service version must match the app before the engine uses it.
 */
export function probeHelperHello(
  endpoint: string,
  appVersion: string,
  timeoutMs = PROBE_TIMEOUT_MS,
): Promise<HelperHello | null> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ path: endpoint })
    const decoder = new FrameDecoder()
    let settled = false
    const finish = (value: HelperHello | null): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      resolve(value)
    }
    const timer = setTimeout(() => finish(null), timeoutMs)
    socket.once('connect', () => {
      try {
        socket.write(
          encodeFrame(
            makeRequest(1, 'hello', {
              protocol_version: '1.2',
              app_version: appVersion,
            }),
          ),
        )
      } catch {
        finish(null)
      }
    })
    socket.on('data', (chunk: Buffer) => {
      try {
        for (const value of decoder.push(chunk)) {
          const msg = classifyMessage(value)
          if (msg.kind !== 'response' || msg.message.id !== 1) continue
          if ('error' in msg.message) {
            finish(null)
            return
          }
          if (typeof msg.message.result !== 'object' || msg.message.result === null) {
            finish(null)
            return
          }
          const record = msg.message.result as Record<string, unknown>
          if (typeof record.protocol_version !== 'string') {
            finish(null)
            return
          }
          finish({
            version: typeof record.version === 'string' ? record.version : undefined,
            platform: typeof record.platform === 'string' ? record.platform : undefined,
            protocol_version: record.protocol_version,
          })
          return
        }
      } catch {
        finish(null)
      }
    })
    socket.once('error', () => finish(null))
  })
}

/**
 * Owns the privileged net-helper process/service. The helper is only
 * responsible for TUN/Wintun capture and routes; the engine owns the overlay
 * session and packet conduit. On Linux/macOS the helper is started through the
 * OS authorization dialog. On Windows it runs as a LocalSystem service
 * installed or repaired through UAC.
 */
export class HelperManager {
  private state: HelperState = { phase: 'unsupported' }
  onState?: (state: HelperState) => void
  private chain: Promise<unknown> = Promise.resolve()
  private starting: Promise<HelperState> | null = null
  private child: ChildProcess | null = null
  private readonly tokenFile: string
  private readonly runtimeDir: string
  private readonly endpoint: string
  private readonly conduit: string
  private readonly stateDir: string
  private readonly external: boolean

  constructor(private readonly opts: Options) {
    const externalEndpoint = process.env.TPORTER_NETHELPER_ENDPOINT
    const externalToken = process.env.TPORTER_NETHELPER_TOKEN_FILE
    this.external = Boolean(externalEndpoint && externalToken)
    const uid = typeof process.getuid === 'function' ? process.getuid() : 0
    this.runtimeDir = path.join(os.tmpdir(), `tporter-nethelper-${uid}`)
    if (process.platform === 'win32') {
      this.endpoint = this.external ? String(externalEndpoint) : windowsControlPipe()
      this.conduit = '\\\\.\\pipe\\tporter-nethelper-conduit'
      this.tokenFile = this.external ? String(externalToken) : windowsTokenFile()
      this.stateDir = path.join(windowsHelperRoot(), 'state')
    } else {
      this.endpoint = this.external ? String(externalEndpoint) : path.join(this.runtimeDir, 'control.sock')
      this.conduit = path.join(this.runtimeDir, 'conduit.sock')
      this.tokenFile = this.external ? String(externalToken) : path.join(opts.userDataDir, 'nethelper.token')
      this.stateDir =
        process.platform === 'darwin'
          ? `/var/db/tporter-nethelper-${uid}`
          : `/var/lib/tporter-nethelper-${uid}`
    }
    if (process.env.TPORTER_DISABLE_HELPER === '1') {
      this.state = { phase: 'unsupported', message: 'net-helper disabled by TPORTER_DISABLE_HELPER' }
    } else if (
      !this.external &&
      process.platform !== 'linux' &&
      process.platform !== 'darwin' &&
      process.platform !== 'win32'
    ) {
      this.state = { phase: 'unsupported', message: 'net-helper is not implemented on this platform yet' }
    } else {
      // init()/ensure() must be allowed to probe and launch the helper. The
      // unsupported default is only for platforms that have no backend.
      this.state = { phase: 'not_installed', endpoint: this.endpoint }
    }
  }

  getState(): HelperState {
    return { ...this.state }
  }

  connection(): HelperConnection | null {
    if (this.state.phase !== 'ready') return null
    return { endpoint: this.endpoint, tokenFile: this.tokenFile }
  }

  /** Detect an already-running helper without prompting for privileges. */
  async init(): Promise<HelperState> {
    if (this.state.phase === 'unsupported') return this.getState()
    const hello = await this.probeHello()
    if (hello && this.versionOK(hello)) {
      this.setState(this.readyState(hello))
      return this.getState()
    }
    if (hello) {
      this.setState({
        phase: 'not_installed',
        endpoint: this.endpoint,
        message: `net-helper version ${hello.version ?? 'unknown'} does not match app version ${this.opts.appVersion}; repair required`,
      })
      return this.getState()
    }
    this.setState({ phase: 'not_installed', endpoint: this.endpoint })
    return this.getState()
  }

  async ensure(force = false): Promise<HelperState> {
    if (this.state.phase === 'unsupported') return this.getState()
    if (!force && this.state.phase === 'ready') {
      const hello = await this.probeHello()
      if (hello && this.versionOK(hello)) {
        this.setState(this.readyState(hello))
        return this.getState()
      }
    }
    if (this.starting) return this.starting
    const next = this.enqueue(() => this.startLocked())
    this.starting = next.finally(() => {
      this.starting = null
    })
    return this.starting
  }

  async stop(): Promise<void> {
    // Do not kill a root/service-owned helper: it may be shared by other
    // windows and its last control session ends with the engine.
    this.child = null
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn)
    this.chain = run.catch(() => undefined)
    return run
  }

  private readyState(hello: HelperHello): HelperState {
    return { phase: 'ready', endpoint: this.endpoint, version: hello.version }
  }

  private versionOK(hello: HelperHello): boolean {
    return helperVersionMatches(hello.version, this.opts.appVersion, this.opts.isPackaged === true, process.platform)
  }

  private probeHello(): Promise<HelperHello | null> {
    return probeHelperHello(this.endpoint, this.opts.appVersion, PROBE_TIMEOUT_MS)
  }

  private async startLocked(): Promise<HelperState> {
    const hello = await this.probeHello()
    if (hello && this.versionOK(hello)) {
      this.setState(this.readyState(hello))
      return this.getState()
    }
    if (this.external) {
      this.setState({
        phase: 'error',
        endpoint: this.endpoint,
        message: hello
          ? `external net-helper version ${hello.version ?? 'unknown'} does not match app version ${this.opts.appVersion}`
          : 'external net-helper is not reachable (TPORTER_NETHELPER_ENDPOINT)',
      })
      return this.getState()
    }
    this.setState({ phase: 'starting', endpoint: this.endpoint })
    try {
      if (!fs.existsSync(this.opts.helperPath)) {
        this.setState({
          phase: 'error',
          endpoint: this.endpoint,
          message: `net-helper binary not found: ${this.opts.helperPath}`,
        })
        return this.getState()
      }
      if (process.platform === 'win32') {
        await this.installWindowsService()
      } else {
        const token = this.ensureToken()
        fs.mkdirSync(this.runtimeDir, { recursive: true, mode: 0o700 })
        try {
          fs.chmodSync(this.runtimeDir, 0o700)
        } catch {
          // best effort
        }
        for (const file of [this.endpoint, this.conduit]) {
          try {
            fs.unlinkSync(file)
          } catch {
            // absent
          }
        }
        await this.launch(token)
      }
    } catch (err) {
      this.setState({
        phase: 'error',
        endpoint: this.endpoint,
        message: messageOf(err),
      })
      this.opts.log('error', `net-helper start failed: ${messageOf(err)}`)
      return this.getState()
    }
    const deadline = Date.now() + START_TIMEOUT_MS
    while (Date.now() < deadline) {
      const probe = await this.probeHello()
      if (probe && this.versionOK(probe)) {
        this.setState(this.readyState(probe))
        this.opts.log('info', `net-helper ready at ${this.endpoint}`)
        return this.getState()
      }
      await sleep(200)
    }
    this.setState({
      phase: 'error',
      endpoint: this.endpoint,
      message:
        process.platform === 'win32'
          ? `net-helper service did not become ready (administrator approval cancelled or service startup failed); see ${windowsServiceLogFile()}`
          : 'net-helper did not open its control socket (authorization cancelled or startup failed)',
    })
    return this.getState()
  }

  /** Install or repair the LocalSystem service through a UAC prompt. */
  private async installWindowsService(): Promise<void> {
    this.assertTrustedWindowsHelper()
    const sid = await currentUserSID()
    this.opts.log('info', 'requesting administrator approval to install the Windows capture service')
    try {
      await runPowerShell(windowsInstallScript(this.opts.helperPath, sid))
    } catch (err) {
      const message = messageOf(err)
      if (/cancel|1223/i.test(message)) {
        throw new Error('capture service installation was cancelled at the administrator prompt')
      }
      throw new Error(`capture service installation failed: ${message}`)
    }
  }

  /**
   * Never run a LocalSystem service from a user-writable directory. Packaged
   * builds must live under Program Files; development builds need an explicit
   * override.
   */
  private assertTrustedWindowsHelper(): void {
    if (this.opts.isPackaged) {
      const roots = [process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(
        (value): value is string => Boolean(value),
      )
      const helper = path.resolve(this.opts.helperPath).toLowerCase()
      const trusted = roots.some((root) => {
        const prefix = path.resolve(root).toLowerCase() + path.sep
        return helper.startsWith(prefix)
      })
      if (!trusted) {
        throw new Error('refusing to install the capture service from a user-writable path; reinstall tporter')
      }
      return
    }
    if (process.env.TPORTER_ALLOW_UNSAFE_HELPER_INSTALL !== '1') {
      throw new Error(
        'refusing to install the capture service from a development build (set TPORTER_ALLOW_UNSAFE_HELPER_INSTALL=1 to override)',
      )
    }
  }

  private async launch(token: string): Promise<void> {
    const args = this.helperArgs()
    const uid = typeof process.getuid === 'function' ? process.getuid() : 0
    if (process.platform === 'linux') {
      const pkexec = findExecutable(['/usr/bin/pkexec', '/bin/pkexec'])
      if (!pkexec) throw new Error('pkexec was not found; install polkit or start the helper manually')
      const child = spawn(pkexec, [this.opts.helperPath, ...args], {
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
      })
      this.child = child
      child.stdout?.on('data', (chunk: Buffer) => this.opts.log('info', chunk.toString('utf8').trim()))
      child.stderr?.on('data', (chunk: Buffer) => this.opts.log('warn', chunk.toString('utf8').trim()))
      child.once('exit', (code, signal) => {
        this.child = null
        if (this.state.phase === 'starting') {
          this.setState({
            phase: 'error',
            endpoint: this.endpoint,
            message: `net-helper exited during startup (${signal ?? code ?? 'unknown'})`,
          })
        } else if (this.state.phase === 'ready') {
          this.setState({ phase: 'not_installed', endpoint: this.endpoint })
        }
      })
      child.once('error', (err) => this.opts.log('error', `net-helper spawn error: ${err.message}`))
      return
    }
    if (process.platform === 'darwin') {
      fs.mkdirSync(path.dirname(this.opts.logFile), { recursive: true, mode: 0o700 })
      const command = darwinLaunchCommand(this.opts.helperPath, args, this.opts.logFile)
      const script = `do shell script ${appleScriptString(command)} with administrator privileges`
      await new Promise<void>((resolve, reject) => {
        const child = spawn('/usr/bin/osascript', ['-e', script], { stdio: ['ignore', 'pipe', 'pipe'] })
        let stderr = ''
        child.stderr?.on('data', (chunk: Buffer) => {
          stderr += chunk.toString('utf8')
        })
        child.once('error', reject)
        child.once('exit', (code) => {
          if (code === 0) resolve()
          else reject(new Error(stderr.trim() || `osascript exited ${code}`))
        })
      })
      return
    }
    throw new Error(`unsupported platform ${process.platform} (uid ${uid})`)
  }

  private helperArgs(): string[] {
    const uid = typeof process.getuid === 'function' ? String(process.getuid()) : '0'
    return [
      'run',
      '--state-dir',
      this.stateDir,
      '--socket',
      this.endpoint,
      '--conduit',
      this.conduit,
      '--token-file',
      this.tokenFile,
      '--allow-uid',
      uid,
      '--log-level',
      'info',
    ]
  }

  private ensureToken(): string {
    try {
      const existing = fs.readFileSync(this.tokenFile, 'utf8').trim()
      if (existing.length >= 32) {
        fs.chmodSync(this.tokenFile, 0o600)
        return existing
      }
    } catch {
      // generate below
    }
    fs.mkdirSync(path.dirname(this.tokenFile), { recursive: true, mode: 0o700 })
    const token = crypto.randomBytes(32).toString('hex')
    fs.writeFileSync(this.tokenFile, token, { mode: 0o600 })
    return token
  }

  private setState(state: HelperState): void {
    this.state = state
    this.opts.log('info', `net-helper state: ${state.phase}${state.message ? ` (${state.message})` : ''}`)
    this.onState?.(this.getState())
  }
}

function findExecutable(candidates: string[]): string | null {
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate
  }
  return null
}

/**
 * Builds the /bin/sh command executed by `osascript ... with administrator
 * privileges`. Every path/argument is quoted exactly once; the log redirect is
 * assembled as a pair so the path never goes through shellQuote twice.
 */
export function darwinLaunchCommand(helperPath: string, args: string[], logFile: string): string {
  return [
    shellQuote(helperPath),
    ...args.map(shellQuote),
    `>> ${shellQuote(logFile)}`,
    '2>&1',
    '&',
  ].join(' ')
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`
}

function appleScriptString(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
