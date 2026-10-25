import { spawn, type ChildProcess } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import type { HelperState } from '../../shared/types'

export interface HelperConnection {
  endpoint: string
  tokenFile: string
}

interface Options {
  userDataDir: string
  appVersion: string
  helperPath: string
  log: (level: 'info' | 'warn' | 'error', message: string) => void
  logFile: string
}

// The macOS/Linux authorization dialog needs time for the user to enter an
// administrator password; do not treat an unanswered dialog as a failed start
// after a few seconds.
const START_TIMEOUT_MS = 120000

/**
 * Owns the privileged net-helper process. The helper is only responsible for
 * TUN/routes; the engine owns the overlay session and packet conduit. On Linux
 * and macOS the helper is started through the OS authorization dialog. The
 * process stays alive after the app quits and is reused on the next launch.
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
    this.endpoint = this.external ? String(externalEndpoint) : path.join(this.runtimeDir, 'control.sock')
    this.conduit = path.join(this.runtimeDir, 'conduit.sock')
    this.tokenFile = this.external ? String(externalToken) : path.join(opts.userDataDir, 'nethelper.token')
    this.stateDir =
      process.platform === 'darwin'
        ? `/var/db/tporter-nethelper-${uid}`
        : `/var/lib/tporter-nethelper-${uid}`
    if (process.env.TPORTER_DISABLE_HELPER === '1') {
      this.state = { phase: 'unsupported', message: 'net-helper disabled by TPORTER_DISABLE_HELPER' }
    } else if (!this.external && process.platform !== 'linux' && process.platform !== 'darwin') {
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
    if (await this.probe()) {
      this.setState({ phase: 'ready', endpoint: this.endpoint })
      return this.getState()
    }
    this.setState({ phase: 'not_installed', endpoint: this.endpoint })
    return this.getState()
  }

  async ensure(force = false): Promise<HelperState> {
    if (this.state.phase === 'unsupported') return this.getState()
    if (!force && this.state.phase === 'ready' && (await this.probe())) return this.getState()
    if (this.starting) return this.starting
    const next = this.enqueue(() => this.startLocked())
    this.starting = next.finally(() => {
      this.starting = null
    })
    return this.starting
  }

  async stop(): Promise<void> {
    // Do not kill a root-owned helper: it may be shared by other windows and
    // its last control session ends with the engine.
    this.child = null
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.chain.then(fn, fn)
    this.chain = run.catch(() => undefined)
    return run
  }

  private async startLocked(): Promise<HelperState> {
    if (await this.probe()) {
      this.setState({ phase: 'ready', endpoint: this.endpoint })
      return this.getState()
    }
    if (this.external) {
      this.setState({
        phase: 'error',
        endpoint: this.endpoint,
        message: 'external net-helper is not reachable (TPORTER_NETHELPER_ENDPOINT)',
      })
      return this.getState()
    }
    this.setState({ phase: 'starting', endpoint: this.endpoint })
    try {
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
      if (!fs.existsSync(this.opts.helperPath)) {
        this.setState({
          phase: 'error',
          endpoint: this.endpoint,
          message: `net-helper binary not found: ${this.opts.helperPath}`,
        })
        return this.getState()
      }
      await this.launch(token)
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
      if (await this.probe()) {
        this.setState({ phase: 'ready', endpoint: this.endpoint })
        this.opts.log('info', `net-helper ready at ${this.endpoint}`)
        return this.getState()
      }
      await sleep(200)
    }
    this.setState({
      phase: 'error',
      endpoint: this.endpoint,
      message: 'net-helper did not open its control socket (authorization cancelled or startup failed)',
    })
    return this.getState()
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

  private probe(): Promise<boolean> {
    return probeEndpoint(this.endpoint)
  }

  private setState(state: HelperState): void {
    this.state = state
    this.opts.log('info', `net-helper state: ${state.phase}${state.message ? ` (${state.message})` : ''}`)
    this.onState?.(this.getState())
  }
}

function probeEndpoint(endpoint: string): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ path: endpoint })
    let settled = false
    const finish = (ok: boolean): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.destroy()
      resolve(ok)
    }
    const timer = setTimeout(() => finish(false), 500)
    socket.once('connect', () => finish(true))
    socket.once('error', () => finish(false))
  })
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
