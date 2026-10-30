import { spawn, type ChildProcess } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { EngineRPC, EngineRPCError } from './engine-rpc'
import type { HelperConnection } from './helper/helper-manager'
import {
  hasCredential,
  installationIdentity,
  type LinkedIdentity,
  type SecureStore,
  type StoredIdentity,
} from './secure-store'
import type { SettingsStore } from './settings'
import { translate, type MessageKey } from '../shared/i18n'
import {
  MAX_AUTO_RECONNECT_ATTEMPTS,
  type AppSettings,
  type EngineEvent,
  type EngineStatus,
  type EnrollInput,
  type HelperState,
  type IdentitySummary,
  type LogEntry,
  type ReconnectState,
} from '../shared/types'

interface Options {
  userDataDir: string
  appVersion: string
  enginePath: string
  settings: SettingsStore
  secure: SecureStore
  getHelper: () => HelperConnection | null
  getHelperState?: () => HelperState
  onStatus?: (status: EngineStatus) => void
  onEvent?: (event: EngineEvent) => void
  onLog?: (entry: LogEntry) => void
}

interface UnlockResponse {
  status: EngineStatus
  credential: string
}

interface EnrollResponse {
  status: EngineStatus
  device_key: string
  credential: string
  center_public_key: string
}

const MAX_LOGS = 500
const MAX_RESTARTS = 5
const SLOG_LINE = /^time=\S+ level=(DEBUG|INFO|WARN|ERROR) msg=/
const AUTO_UNLOCK_BASE_DELAY_MS = 2000
const AUTO_UNLOCK_MAX_DELAY_MS = 30000
const NON_RETRYABLE_UNLOCK_CODES = new Set([
  'not_bound',
  'unauthorized',
  'credential_expired',
  'device_revoked',
  'invalid_credentials',
  'account_locked',
  'session_superseded',
  'password_change_required',
  'invalid_center',
  'invalid_params',
  'invalid_request',
  'engine_not_running',
  'engine_closed',
  'helper_unavailable',
])

/** User-facing explanations; raw engine/RPC details stay in the logs. */
const FAILURE_REASON_KEYS: Record<string, MessageKey> = {
  center_unreachable: 'error.network',
  invalid_center: 'error.invalidCenter',
  credential_expired: 'error.credential',
  not_bound: 'error.credential',
  device_revoked: 'error.deviceRevoked',
  unauthorized: 'error.unauthorized',
  session_superseded: 'app.sessionSuperseded',
  invalid_credentials: 'error.invalidCredentials',
  account_locked: 'error.accountLocked',
  rate_limited: 'error.rateLimited',
  password_change_required: 'error.passwordChange',
  session_failed: 'error.sessionFailed',
  center_error: 'error.server',
  version_mismatch: 'error.versionMismatch',
  invalid_params: 'error.invalidRequest',
  invalid_request: 'error.invalidRequest',
  engine_not_running: 'error.engineUnavailable',
  engine_closed: 'error.engineUnavailable',
  not_unlocked: 'error.engineUnavailable',
  helper_unavailable: 'error.helperUnavailable',
}

/** Delay before the next automatic unlock attempt (2s, 4s, ... capped at 30s). */
export function autoUnlockDelayMs(attempt: number): number {
  const step = Math.max(1, Math.min(10, Math.floor(attempt)))
  return Math.min(AUTO_UNLOCK_MAX_DELAY_MS, AUTO_UNLOCK_BASE_DELAY_MS * 2 ** (step - 1))
}

/** Transient unlock failures are retried; credential/identity failures are not. */
export function unlockRetryable(err: unknown): boolean {
  if (!(err instanceof EngineRPCError)) return true
  return !NON_RETRYABLE_UNLOCK_CODES.has(err.code)
}

/** A connection attempt must not start while the capture helper is unusable. */
export function helperBlocksConnect(state: HelperState): boolean {
  return state.phase === 'not_installed' || state.phase === 'starting' || state.phase === 'error'
}

export class EngineManager {
  private child: ChildProcess | null = null
  private rpc: EngineRPC | null = null
  private endpoint = ''
  private status: EngineStatus = { state: 'locked', traffic_up: 0, traffic_down: 0 }
  private logs: LogEntry[] = []
  private stopping = false
  private restarting = false
  private restartAttempts = 0
  private startPromise: Promise<void> | null = null
  private stderrBuffer = ''
  private settings: AppSettings
  private helper: HelperConnection | null = null
  private storedIdentity: StoredIdentity | null
  private autoUnlockTimer: NodeJS.Timeout | null = null
  private autoUnlockAttempts = 0
  private unlockInFlight: Promise<UnlockResponse> | null = null
  private lastNotifiedError = ''
  private lastFailureReason = ''
  private cancelRequested = false
  private enrollInFlight = false
  private everConnected = false
  private reconnect: ReconnectState = {
    phase: 'idle',
    attempt: 0,
    maxAttempts: MAX_AUTO_RECONNECT_ATTEMPTS,
  }

  onStatus?: (status: EngineStatus) => void
  onEvent?: (event: EngineEvent) => void

  constructor(private readonly opts: Options) {
    this.onStatus = opts.onStatus
    this.onEvent = opts.onEvent
    this.settings = opts.settings.load()
    this.storedIdentity = null
  }

  /** Loads the installation identity from secure storage after the app is ready. */
  async init(): Promise<void> {
    this.storedIdentity = await this.opts.secure.load()
  }

  /** Disables silent unlock for this process and drops any persisted session credential. */
  async requireLoginOnStartup(): Promise<void> {
    const identity = await this.opts.secure.load()
    if (!identity) {
      this.storedIdentity = null
      return
    }
    const retained = installationIdentity(identity)
    this.storedIdentity = retained
    if (!hasCredential(identity)) return
    try {
      await this.opts.secure.save(retained)
      this.addAppLog('info', 'startup requires sign-in; stored session credential discarded')
    } catch (err) {
      this.addAppLog(
        'error',
        `failed to discard the stored session credential: ${messageOf(err)}; sign-in is still required for this launch`,
      )
    }
  }

  getStatus(): EngineStatus {
    return this.status
  }

  getReconnect(): ReconnectState {
    return { ...this.reconnect }
  }

  getLogs(): LogEntry[] {
    return [...this.logs]
  }

  identity(): IdentitySummary | null {
    const id = this.storedIdentity
    if (!id) return null
    return {
      center: id.center,
      deviceName: id.deviceName,
      deviceId: id.deviceId,
      peerId: id.peerId,
      loggedIn: hasCredential(id),
    }
  }

  /** True once a device identity has been loaded or enrolled in this process. */
  hasIdentity(): boolean {
    return this.storedIdentity !== null
  }

  /** True when a login credential is present; a retained key alone is not enough. */
  isSignedIn(): boolean {
    return hasCredential(this.storedIdentity)
  }

  updateSettings(settings: AppSettings): void {
    this.settings = settings
    this.opts.settings.save(settings)
  }

  setHelper(helper: HelperConnection | null): void {
    this.helper = helper
  }

  addAppLog(level: string, message: string): void {
    this.addLog('app', level, message)
  }

  async start(): Promise<void> {
    if (this.rpc?.connected) return
    if (this.startPromise) return this.startPromise
    this.startPromise = this.doStart().finally(() => {
      this.startPromise = null
    })
    return this.startPromise
  }

  private async doStart(): Promise<void> {
    this.stopping = false
    this.helper = this.opts.getHelper()
    this.endpoint = this.makeEndpoint()
    this.spawnEngine()
    try {
      await this.connectRPC()
      await this.hello()
      const identity = this.storedIdentity ?? (await this.opts.secure.load())
      if (identity) this.storedIdentity = identity
      if (identity && hasCredential(identity)) {
        await this.unlockWithIdentity(identity)
      } else {
        const status = await this.request<EngineStatus>('status')
        if (status) {
          this.resetReconnect()
          this.setStatus(this.engineStatus(status))
        }
      }
      this.restartAttempts = 0
    } catch (err) {
      if (this.cancelRequested) {
        this.setStatus({ state: 'locked', traffic_up: 0, traffic_down: 0 })
        throw err
      }
      this.addLog('app', 'error', `engine start failed: ${messageOf(err)}`)
      const reason = this.failureReason(err)
      this.lastFailureReason = reason
      this.setStatus({ ...this.status, state: 'error', last_error: reason })
      this.setReconnect({
        phase: 'failed',
        attempt: this.autoUnlockAttempts,
        nextRetryAt: undefined,
        reason,
        failedAt: Date.now(),
      })
      throw err
    }
  }

  private spawnEngine(): void {
    const args = ['--control', this.endpoint, '--log-level', 'info']
    if (this.settings.relayOnly) args.push('--relay-only')
    if (this.helper) {
      args.push('--helper-socket', this.helper.endpoint, '--helper-token-file', this.helper.tokenFile)
    }
    const child = spawn(this.opts.enginePath, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    })
    this.child = child
    child.stderr?.on('data', (chunk: Buffer) => this.consumeOutput(chunk.toString('utf8'), 'engine'))
    child.stdout?.on('data', (chunk: Buffer) => this.consumeOutput(chunk.toString('utf8'), 'engine'))
    child.on('error', (err) => {
      this.addLog('app', 'error', `engine spawn error: ${err.message}`)
    })
    child.on('exit', (code, signal) => {
      this.child = null
      this.rpc?.close()
      this.rpc = null
      if (this.stopping) return
      const raw = `engine exited (${signal ?? code ?? 'unknown'})`
      this.addLog('app', 'warn', raw)
      const reason = translate(this.settings.language, 'error.engineUnavailable')
      this.lastFailureReason = reason
      this.setStatus({ ...this.status, state: 'error', last_error: reason })
      this.scheduleRestart()
    })
  }

  private scheduleRestart(): void {
    if (this.restarting || this.stopping) return
    if (this.restartAttempts >= MAX_RESTARTS) {
      this.addLog('app', 'error', 'engine restart limit reached')
      return
    }
    this.restarting = true
    const delay = Math.min(30000, 1000 * 2 ** this.restartAttempts)
    this.restartAttempts++
    setTimeout(() => {
      this.restarting = false
      if (this.stopping) return
      this.start().catch((err) => {
        this.addLog('app', 'error', `engine restart failed: ${messageOf(err)}`)
      })
    }, delay)
  }

  private async connectRPC(): Promise<void> {
    this.rpc?.close()
    const rpc = new EngineRPC(this.endpoint)
    rpc.on('event', (event: EngineEvent) => this.handleEngineEvent(event))
    rpc.on('error', (err: Error) => this.addLog('app', 'warn', `engine control: ${err.message}`))
    this.rpc = rpc
    const deadline = Date.now() + 10000
    let lastErr: unknown = null
    while (Date.now() < deadline) {
      if (!this.child) throw new Error('engine process exited before control connect')
      try {
        await rpc.connect(750)
        return
      } catch (err) {
        lastErr = err
        await sleep(100)
      }
    }
    rpc.close()
    throw new Error(`control socket not ready: ${messageOf(lastErr)}`)
  }

  private async hello(): Promise<void> {
    await this.request('hello', {
      protocol_version: '1.1',
      app_version: this.opts.appVersion,
      nonce: randomBytes(8).toString('hex'),
    })
  }

  private async unlockWithIdentity(identity: LinkedIdentity): Promise<void> {
    this.storedIdentity = identity
    this.autoUnlockAttempts = 0
    this.setReconnect({
      phase: 'connecting',
      attempt: 0,
      nextRetryAt: undefined,
      reason: undefined,
      failedAt: undefined,
    })
    try {
      await this.applyUnlock(identity)
    } catch (err) {
      this.handleUnlockFailure(err)
    }
  }

  private async applyUnlock(identity: LinkedIdentity): Promise<UnlockResponse> {
    if (this.cancelRequested) throw new EngineRPCError('cancelled', 'connection attempt cancelled')
    const helper = this.opts.getHelperState?.() ?? { phase: 'unsupported' as const }
    if (helperBlocksConnect(helper)) {
      throw new EngineRPCError('helper_unavailable', helper.message || `net-helper is ${helper.phase}`)
    }
    const result = await this.requestUnlock(identity)
    this.storedIdentity = { ...identity, credential: result.credential }
    this.everConnected = true
    if (this.settings.center !== identity.center) {
      const current = this.opts.settings.load()
      this.settings = { ...current, center: identity.center }
      try {
        this.opts.settings.save(this.settings)
      } catch (err) {
        this.addLog('app', 'warn', `failed to persist center setting: ${messageOf(err)}`)
      }
    }
    this.autoUnlockAttempts = 0
    this.clearAutoUnlockTimer()
    this.lastNotifiedError = ''
    this.resetReconnect()
    this.setStatus(result.status)
    return result
  }

  private requestUnlock(identity: LinkedIdentity): Promise<UnlockResponse> {
    if (this.unlockInFlight) return this.unlockInFlight
    const pending = this.request<UnlockResponse>(
      'unlock',
      { center: identity.center, device_key: identity.deviceKey, credential: identity.credential },
      60000,
    )
    this.unlockInFlight = pending.finally(() => {
      this.unlockInFlight = null
    })
    return this.unlockInFlight
  }

  private handleUnlockFailure(err: unknown, notify = true): void {
    if (this.cancelRequested) return
    const code = err instanceof EngineRPCError ? err.code : ''
    const unauthorized = [
      'credential_expired',
      'device_revoked',
      'unauthorized',
      'not_bound',
      'session_superseded',
    ].includes(code)
    const retryable =
      unlockRetryable(err) && !this.stopping && hasCredential(this.storedIdentity)
    const reason = this.failureReason(err)
    this.lastFailureReason = reason
    this.setStatus({
      ...this.status,
      state: unauthorized ? 'unauthorized' : 'error',
      last_error: reason,
    })
    this.addLog(
      'app',
      retryable ? 'warn' : 'error',
      `unlock failed${code ? ` (${code})` : ''}: ${messageOf(err)}`,
    )
    if (notify) this.notifyError(code, reason)
    if (retryable) {
      this.scheduleAutoUnlock(reason)
    } else {
      this.clearAutoUnlockTimer()
      this.setReconnect({
        phase: 'failed',
        attempt: this.autoUnlockAttempts,
        nextRetryAt: undefined,
        reason,
        failedAt: Date.now(),
      })
    }
  }

  /**
   * The engine emits an `error` event alongside the failed RPC response, and
   * automatic reconnect retries repeat it. Keep one toast per distinct message
   * until the connection succeeds or the user starts a new manual attempt.
   */
  private notifyError(code: string, message: string): void {
    if (message && message === this.lastNotifiedError) return
    this.lastNotifiedError = message
    this.onEvent?.({ event: 'error', data: { code, message } })
  }

  private failureReason(err: unknown): string {
    if (err instanceof EngineRPCError) return this.failureReasonForCode(err.code, err.message)
    return translate(this.settings.language, 'error.engineUnavailable')
  }

  private failureReasonForCode(code: string, raw = ''): string {
    if (code === 'session_failed' && /net-helper|helper|capture/i.test(raw)) {
      return translate(this.settings.language, 'error.helperUnavailable')
    }
    if (code === 'session_failed' && /gateway|relay candidate|relay-only/i.test(raw)) {
      return translate(this.settings.language, 'error.gatewayUnavailable')
    }
    return translate(this.settings.language, FAILURE_REASON_KEYS[code] ?? 'error.unknown')
  }

  private failureReasonFromMessage(raw: string): string {
    if (/net-helper|helper|capture/i.test(raw)) {
      return translate(this.settings.language, 'error.helperUnavailable')
    }
    if (/gateway|relay candidate|relay-only/i.test(raw)) {
      return translate(this.settings.language, 'error.gatewayUnavailable')
    }
    return translate(this.settings.language, 'error.sessionFailed')
  }

  /** Engine statuses may carry raw protocol errors; keep them out of the UI. */
  private engineStatus(status: EngineStatus): EngineStatus {
    if (!status.last_error) return status
    return {
      ...status,
      last_error: this.lastFailureReason || this.failureReasonForCode(''),
    }
  }

  private scheduleAutoUnlock(reason: string): void {
    if (this.stopping || this.cancelRequested) return
    if (!hasCredential(this.storedIdentity) || this.autoUnlockTimer) return
    if (this.autoUnlockAttempts >= MAX_AUTO_RECONNECT_ATTEMPTS) {
      this.setReconnect({
        phase: 'failed',
        attempt: this.autoUnlockAttempts,
        nextRetryAt: undefined,
        reason,
        failedAt: Date.now(),
      })
      this.addLog('app', 'warn', `automatic reconnect limit reached (${MAX_AUTO_RECONNECT_ATTEMPTS})`)
      return
    }
    this.autoUnlockAttempts += 1
    const delay = autoUnlockDelayMs(this.autoUnlockAttempts)
    this.setReconnect({
      phase: 'retrying',
      attempt: this.autoUnlockAttempts,
      nextRetryAt: Date.now() + delay,
      reason,
      failedAt: undefined,
    })
    this.addLog(
      'app',
      'info',
      `automatic reconnect scheduled in ${Math.round(delay / 1000)}s (attempt ${this.autoUnlockAttempts}/${MAX_AUTO_RECONNECT_ATTEMPTS})`,
    )
    const timer = setTimeout(() => {
      this.autoUnlockTimer = null
      void this.retryAutoUnlock()
    }, delay)
    this.autoUnlockTimer = timer
    if (typeof timer.unref === 'function') timer.unref()
  }

  private async retryAutoUnlock(): Promise<void> {
    if (this.stopping || this.cancelRequested) return
    const identity = this.storedIdentity
    if (!hasCredential(identity)) return
    if (!this.rpc?.connected) {
      const reason = translate(this.settings.language, 'error.engineUnavailable')
      this.lastFailureReason = reason
      this.setStatus({ ...this.status, state: 'error', last_error: reason })
      this.setReconnect({
        phase: 'failed',
        attempt: this.autoUnlockAttempts,
        nextRetryAt: undefined,
        reason,
        failedAt: Date.now(),
      })
      return
    }
    const attempts = this.autoUnlockAttempts
    this.setReconnect({
      phase: 'connecting',
      attempt: attempts,
      nextRetryAt: undefined,
      reason: this.reconnect.reason,
      failedAt: undefined,
    })
    try {
      await this.applyUnlock(identity)
      this.addLog('app', 'info', `automatic reconnect succeeded after ${attempts} attempt(s)`)
    } catch (err) {
      this.handleUnlockFailure(err, false)
    }
  }

  private clearAutoUnlockTimer(): void {
    if (!this.autoUnlockTimer) return
    clearTimeout(this.autoUnlockTimer)
    this.autoUnlockTimer = null
  }

  async enroll(input: EnrollInput): Promise<EngineStatus> {
    this.cancelRequested = false
    this.everConnected = false
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    this.lastNotifiedError = ''
    this.resetReconnect()
    this.enrollInFlight = true
    try {
      await this.start()
      const existing = (await this.opts.secure.load()) ?? this.storedIdentity
      const result = await this.request<EnrollResponse>(
        'enroll',
        {
          center: input.center,
          username: input.username,
          password: input.password,
          device_name: input.deviceName,
          platform: platformName(),
          ...(existing?.deviceKey ? { device_key: existing.deviceKey } : {}),
        },
        60000,
      )
      const identity: StoredIdentity = {
        center: input.center,
        deviceName: input.deviceName,
        deviceKey: result.device_key,
        credential: result.credential,
        centerPublicKey: result.center_public_key,
        deviceId: result.status.device_id,
        peerId: result.status.peer_id ?? existing?.peerId,
      }
      await this.opts.secure.save(identity)
      this.storedIdentity = identity
      this.clearAutoUnlockTimer()
      this.autoUnlockAttempts = 0
      const current = this.opts.settings.load()
      this.settings = { ...current, center: input.center, deviceName: input.deviceName }
      this.opts.settings.save(this.settings)

      if (result.status.state === 'online') {
        this.everConnected = true
        this.resetReconnect()
        this.setStatus(result.status)
        return this.status
      }

      // Enrollment only covers center authentication. If the overlay session
      // could not be established, keep the saved identity and enter the same
      // reconnect flow as a manual unlock instead of sending the user back to
      // the login form.
      const raw = result.status.last_error ?? ''
      const reason =
        result.status.state === 'unauthorized'
          ? translate(this.settings.language, 'error.credential')
          : this.failureReasonFromMessage(raw)
      this.lastFailureReason = reason
      this.setStatus({ ...result.status, last_error: reason })
      if (result.status.state !== 'unauthorized' && hasCredential(this.storedIdentity)) {
        this.scheduleAutoUnlock(reason)
      } else {
        this.setReconnect({
          phase: 'failed',
          attempt: 0,
          nextRetryAt: undefined,
          reason,
          failedAt: Date.now(),
        })
      }
      return this.status
    } finally {
      this.enrollInFlight = false
    }
  }

  private unlockAlreadySettled(): boolean {
    return (
      this.cancelRequested ||
      this.status.state === 'online' ||
      this.reconnect.phase === 'retrying' ||
      this.reconnect.phase === 'failed'
    )
  }

  async unlock(): Promise<EngineStatus> {
    this.cancelRequested = false
    this.lastNotifiedError = ''
    const identity = this.storedIdentity ?? (await this.opts.secure.load())
    if (!hasCredential(identity)) {
      throw new EngineRPCError('not_bound', translate(this.settings.language, 'bind.titleBind'))
    }
    this.storedIdentity = identity
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    this.setReconnect({
      phase: 'connecting',
      attempt: 0,
      nextRetryAt: undefined,
      reason: undefined,
      failedAt: undefined,
    })
    await this.start()
    if (this.unlockAlreadySettled()) return this.status
    const helper = this.opts.getHelper()
    if (this.helper?.endpoint !== helper?.endpoint) {
      // The helper became available (or changed) after the engine started; a
      // restart picks up the capture backend before the unlock.
      this.helper = helper
      await this.restart()
    }
    if (this.unlockAlreadySettled()) return this.status
    const current = this.storedIdentity ?? identity
    if (!hasCredential(current)) {
      throw new EngineRPCError('not_bound', translate(this.settings.language, 'bind.titleBind'))
    }
    this.storedIdentity = current
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    this.setReconnect({
      phase: 'connecting',
      attempt: 0,
      nextRetryAt: undefined,
      reason: undefined,
      failedAt: undefined,
    })
    try {
      const result = await this.applyUnlock(current)
      return result.status
    } catch (err) {
      this.handleUnlockFailure(err)
      throw err
    }
  }

  async lock(): Promise<EngineStatus> {
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    this.resetReconnect()
    if (!this.rpc?.connected) {
      this.setStatus({ ...this.status, state: 'locked' })
      return this.status
    }
    const status = await this.request<EngineStatus>('lock')
    this.setStatus(status)
    return this.status
  }

  async cancel(): Promise<EngineStatus> {
    this.cancelRequested = true
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    this.lastNotifiedError = ''
    this.resetReconnect()
    this.addAppLog('info', 'connection attempt cancelled')
    try {
      await this.stop()
    } catch (err) {
      this.addAppLog('warn', `connection cancel failed: ${messageOf(err)}`)
    }
    this.setStatus({ state: 'locked', traffic_up: 0, traffic_down: 0 })
    return this.status
  }

  async refresh(): Promise<EngineStatus> {
    const status = await this.request<EngineStatus>('refresh', undefined, 60000)
    this.setStatus(status)
    return this.status
  }

  async logout(): Promise<void> {
    this.addAppLog('info', 'signing out; stopping engine')
    this.cancelRequested = false
    this.everConnected = false
    this.resetReconnect()
    try {
      await this.stop()
    } catch (err) {
      this.addAppLog('warn', `engine stop failed during logout: ${messageOf(err)}`)
    }
    this.setStatus({ state: 'stopped', traffic_up: 0, traffic_down: 0 })
    const existing = (await this.opts.secure.load()) ?? this.storedIdentity
    if (!existing) {
      this.storedIdentity = null
      this.addAppLog('info', 'no local device identity to retain')
      return
    }
    const retained = installationIdentity(existing)
    try {
      await this.opts.secure.save(retained)
      this.storedIdentity = retained
      this.addAppLog('info', 'local device identity retained')
    } catch (err) {
      // Never delete the installation key on a failed rewrite: losing it would
      // permanently change the PeerID. Keep the old file, stay signed out in
      // this process, and surface the error.
      this.storedIdentity = retained
      this.addAppLog(
        'error',
        `failed to retain local device identity: ${messageOf(err)}; the existing identity file was kept`,
      )
    }
  }

  async stop(): Promise<void> {
    this.stopping = true
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    const rpc = this.rpc
    if (rpc?.connected) {
      try {
        await rpc.request('shutdown', undefined, 3000)
      } catch {
        // force kill below
      }
    }
    rpc?.close()
    this.rpc = null
    const child = this.child
    if (child) {
      const exited = new Promise<void>((resolve) => child.once('exit', () => resolve()))
      child.kill()
      await Promise.race([exited, sleep(2000)])
      if (this.child) {
        try {
          this.child.kill('SIGKILL')
        } catch {
          // already gone
        }
      }
      this.child = null
    }
    this.setStatus({ state: 'stopped', traffic_up: 0, traffic_down: 0 })
    this.resetReconnect()
  }

  async restart(): Promise<void> {
    await this.stop()
    this.stopping = false
    await this.start()
  }

  private request<T>(method: string, params?: unknown, timeout = 15000): Promise<T> {
    if (!this.rpc) return Promise.reject(new EngineRPCError('engine_not_running', 'engine is not running'))
    return this.rpc.request<T>(method, params, timeout)
  }

  private handleEngineEvent(event: EngineEvent): void {
    if (event.event === 'credential.updated') {
      const credential = (event.data as { credential?: string } | null)?.credential
      if (credential && hasCredential(this.storedIdentity)) {
        this.storedIdentity = { ...this.storedIdentity, credential }
      }
      return
    }
    if (event.event === 'status.changed' || event.event === 'device.changed') {
      const status = event.data as EngineStatus
      if (status?.state) {
        const clean = this.engineStatus(status)
        this.setStatus(clean)
        if (clean.state === 'online') {
          this.everConnected = true
          this.resetReconnect()
        } else if (clean.state === 'locked' || clean.state === 'stopped') {
          this.resetReconnect()
        }
      }
      return
    }
    if (event.event === 'log') {
      const entry = event.data as LogEntry
      if (entry?.at) this.recordLog(entry)
      this.onEvent?.(event)
      return
    }
    if (event.event === 'error') {
      const data = event.data as { code?: string; message?: string } | null
      const code = data?.code ?? ''
      const raw = data?.message ?? 'engine error'
      this.addLog('app', 'warn', `engine error${code ? ` (${code})` : ''}: ${raw}`)
      if (this.cancelRequested || this.enrollInFlight) return
      // The pending unlock RPC reports the authoritative reason; do not surface
      // the raw engine copy as a separate notification.
      if (this.unlockInFlight) return
      const reason = this.failureReasonForCode(code, raw)
      this.lastFailureReason = reason
      this.setStatus({ ...this.status, last_error: reason })
      if (this.reconnect.phase !== 'retrying') {
        const retryable =
          hasCredential(this.storedIdentity) && !NON_RETRYABLE_UNLOCK_CODES.has(code)
        if (retryable) {
          this.scheduleAutoUnlock(reason)
        } else {
          this.setReconnect({
            phase: 'failed',
            attempt: this.autoUnlockAttempts,
            nextRetryAt: undefined,
            reason,
            failedAt: Date.now(),
          })
        }
      }
      this.notifyError(code, reason)
      return
    }
    this.onEvent?.(event)
  }

  private setReconnect(next: Partial<ReconnectState>): void {
    const value: ReconnectState = { ...this.reconnect, ...next }
    if (value.phase !== 'idle' && this.reconnect.phase === 'idle' && next.initial === undefined) {
      value.initial = !this.everConnected
    }
    if (value.phase === 'idle') value.initial = undefined
    const current = this.reconnect
    if (
      value.phase === current.phase &&
      value.attempt === current.attempt &&
      value.nextRetryAt === current.nextRetryAt &&
      value.reason === current.reason &&
      value.failedAt === current.failedAt &&
      value.initial === current.initial
    ) {
      return
    }
    this.reconnect = value
    this.onEvent?.({ event: 'reconnect.changed', data: this.getReconnect() })
  }

  private resetReconnect(): void {
    this.clearAutoUnlockTimer()
    this.autoUnlockAttempts = 0
    this.setReconnect({
      phase: 'idle',
      attempt: 0,
      maxAttempts: MAX_AUTO_RECONNECT_ATTEMPTS,
      nextRetryAt: undefined,
      reason: undefined,
      failedAt: undefined,
      initial: undefined,
    })
  }

  private setStatus(status: EngineStatus): void {
    if (!status.last_error) this.lastFailureReason = ''
    const cleaned: EngineStatus = status.gateway_states
      ? {
          ...status,
          gateway_states: status.gateway_states.map((state) => ({
            ...state,
            last_error: undefined,
          })),
        }
      : status
    this.status = cleaned
    this.onStatus?.(cleaned)
    this.onEvent?.({ event: 'status.changed', data: cleaned })
  }

  private consumeOutput(text: string, source: 'engine' | 'app'): void {
    this.stderrBuffer += text
    let idx = this.stderrBuffer.indexOf('\n')
    while (idx >= 0) {
      const line = this.stderrBuffer.slice(0, idx).trim()
      this.stderrBuffer = this.stderrBuffer.slice(idx + 1)
      if (line) {
        const level = /level=(ERROR|WARN)/.exec(line)?.[1]?.toLowerCase() ?? 'info'
        if (!(source === 'engine' && this.rpc?.connected && SLOG_LINE.test(line))) {
          this.addLog(source, level, line)
        }
      }
      idx = this.stderrBuffer.indexOf('\n')
    }
  }

  private addLog(source: 'engine' | 'app', level: string, message: string): void {
    const written = this.recordLog({ at: Date.now(), source, level, message })
    if (written) this.onEvent?.({ event: 'log', data: written })
  }

  private recordLog(entry: LogEntry): LogEntry | null {
    this.logs.push({
      at: entry.at || Date.now(),
      source: entry.source === 'app' ? 'app' : 'engine',
      level: entry.level || 'info',
      message: entry.message || '',
    })
    if (this.logs.length > MAX_LOGS) this.logs.splice(0, this.logs.length - MAX_LOGS)
    const written = this.logs[this.logs.length - 1]
    if (written) this.opts.onLog?.(written)
    return written ?? null
  }

  private makeEndpoint(): string {
    if (process.platform === 'win32') {
      return `\\\\.\\pipe\\tporter-engine-${randomBytes(8).toString('hex')}`
    }
    const dir = path.join(this.opts.userDataDir, 'engine')
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    let endpoint = path.join(dir, 'control.sock')
    if (Buffer.byteLength(endpoint) > 100) {
      const uid = typeof process.getuid === 'function' ? process.getuid() : 'user'
      const fallbackDir = path.join(os.tmpdir(), `tporter-${uid}-${randomBytes(4).toString('hex')}`)
      fs.mkdirSync(fallbackDir, { recursive: true, mode: 0o700 })
      endpoint = path.join(fallbackDir, 'engine.sock')
    }
    return endpoint
  }
}

function platformName(): string {
  switch (process.platform) {
    case 'win32':
      return 'windows'
    case 'darwin':
      return 'macos'
    default:
      return 'linux'
  }
}

function messageOf(err: unknown): string {
  if (err instanceof Error) return err.message
  return String(err)
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}
