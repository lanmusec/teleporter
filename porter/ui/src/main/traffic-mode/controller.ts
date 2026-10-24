import type { EngineStatus, SystemProxyState } from '../../shared/types'
import {
  DEFAULT_LANGUAGE,
  normalizeLanguage,
  translate,
  type Language,
  type MessageKey,
  type MessageParams,
} from '../../shared/i18n'
import {
  normalizeTrafficMode,
  type TrafficMode,
  type TrafficModeState,
  type TunState,
} from '../../shared/tun'
import type { SettingsStore } from '../settings'
import type { TunEnableOptions } from '../tun/controller'

export interface TrafficModeSystemProxy {
  setSuppressed(suppressed: boolean): Promise<SystemProxyState>
  setDesired(enabled: boolean): Promise<SystemProxyState>
  getState(): SystemProxyState
}

export interface TrafficModeTun {
  init(desired: boolean): Promise<TunState>
  enable(options?: TunEnableOptions): Promise<TunState>
  disable(): Promise<TunState>
  uninstall(): Promise<TunState>
  suspend(reason: 'screenLocked' | 'systemSleep'): Promise<TunState>
  resume(): Promise<TunState>
  logout(): Promise<TunState>
  prepareForQuit(): Promise<void>
  syncEngine(status: EngineStatus): Promise<void>
  applySettings(): Promise<void>
  setLanguage(language: Language): void
  getState(): TunState
}

export interface TrafficModeControllerOptions {
  settings: SettingsStore
  systemProxy: TrafficModeSystemProxy
  tun: TrafficModeTun
  getEngineStatus: () => EngineStatus
  onState: (state: TrafficModeState) => void
  getLanguage?: () => Language
  log?: (level: 'info' | 'warn' | 'error', message: string) => void
}

/**
 * 接入模式切换的唯一串行入口。代理与 TUN 互斥：进入 TUN 前先恢复并抑制
 * 系统代理；切回代理前必须确认 TUN 已完全恢复，否则保持 TUN 意图。
 */
export class TrafficModeController {
  private chain: Promise<unknown> = Promise.resolve()
  private mode: TrafficMode
  private switching = false
  private messageKey: MessageKey | null = null
  private messageParams: MessageParams | undefined
  private language: Language = DEFAULT_LANGUAGE

  constructor(private readonly opts: TrafficModeControllerOptions) {
    this.mode = normalizeTrafficMode(opts.settings.load().trafficMode)
    this.language = normalizeLanguage(opts.getLanguage?.())
  }

  getState(): TrafficModeState {
    return {
      mode: this.mode,
      switching: this.switching,
      message: this.messageKey ? this.text(this.messageKey, this.messageParams) : undefined,
    }
  }

  setLanguage(language: Language): void {
    this.language = normalizeLanguage(language)
    this.opts.tun.setLanguage(this.language)
    this.emit()
  }

  /** 启动第一步：按持久化模式抑制系统代理，必须在 systemProxy.init 前完成。 */
  prepare(): Promise<void> {
    return this.enqueue(async () => {
      this.mode = normalizeTrafficMode(this.opts.settings.load().trafficMode)
      this.emit()
      try {
        await this.opts.systemProxy.setSuppressed(this.mode === 'tun')
      } catch (err) {
        this.log('warn', `启动时同步系统代理抑制状态失败：${messageOf(err)}`)
      }
    })
  }

  /** 启动第二步：在系统代理恢复遗留状态后初始化 TUN（绝不提权）。 */
  start(): Promise<TrafficModeState> {
    return this.enqueue(async () => {
      this.mode = normalizeTrafficMode(this.opts.settings.load().trafficMode)
      try {
        await this.opts.tun.init(this.mode === 'tun')
      } catch (err) {
        this.log('error', `启动 TUN 捕获失败：${messageOf(err)}`)
      }
      this.emit()
      return this.getState()
    })
  }

  init(): Promise<TrafficModeState> {
    return this.enqueue(async () => {
      this.mode = normalizeTrafficMode(this.opts.settings.load().trafficMode)
      this.emit()
      try {
        await this.opts.systemProxy.setSuppressed(this.mode === 'tun')
      } catch (err) {
        this.log('warn', `启动时同步系统代理抑制状态失败：${messageOf(err)}`)
      }
      try {
        await this.opts.tun.init(this.mode === 'tun')
      } catch (err) {
        this.log('error', `启动 TUN 捕获失败：${messageOf(err)}`)
      }
      this.emit()
      return this.getState()
    })
  }

  setMode(mode: TrafficMode): Promise<TrafficModeState> {
    return this.enqueue(() => this.setModeLocked(normalizeTrafficMode(mode)))
  }

  private async setModeLocked(mode: TrafficMode): Promise<TrafficModeState> {
    if (mode === this.mode && mode !== 'tun') return this.getState()
    // 再次选择 TUN（阶段为 pending/error/conflict）是用户显式重试，允许重新安装/提权。
    this.switching = true
    this.clearMessage()
    this.emit()
    try {
      if (mode === 'tun') {
        await this.enableTunLocked()
      } else {
        await this.disableTunLocked()
      }
    } finally {
      this.switching = false
      this.emit()
    }
    return this.getState()
  }

  private async enableTunLocked(): Promise<TrafficModeState> {
    try {
      this.persist('tun')
    } catch (err) {
      this.setMessage('trafficMode.saveFailed', { detail: messageOf(err) })
      return this.getState()
    }
    this.mode = 'tun'
    this.emit()
    // 互斥不变量：系统代理未完全恢复前不得启用 TUN；模式意图已保存，可重试。
    try {
      const proxy = await this.opts.systemProxy.setSuppressed(true)
      if (proxy.phase === 'conflict' || proxy.phase === 'error') {
        this.setMessage('trafficMode.proxyRestoreFailed', {
          detail: proxy.message ?? proxy.phase,
        })
        return this.getState()
      }
    } catch (err) {
      this.setMessage('trafficMode.proxyRestoreFailed', { detail: messageOf(err) })
      return this.getState()
    }
    const state = await this.opts.tun.enable({ allowInstall: true })
    if (state.phase === 'error' || state.phase === 'conflict') {
      this.setMessage('trafficMode.tunPending', { detail: state.message ?? state.phase })
    }
    return this.getState()
  }

  private async disableTunLocked(): Promise<TrafficModeState> {
    const state = await this.opts.tun.disable()
    // unsupported 平台从未建立捕获，允许切回代理；其余非 disabled 状态一律阻断。
    if (state.phase !== 'disabled' && state.phase !== 'unsupported') {
      this.mode = 'tun'
      this.setMessage('trafficMode.restoreBlocked', {
        detail: state.message ?? state.phase,
      })
      return this.getState()
    }
    try {
      this.persist('proxy')
    } catch (err) {
      this.mode = 'tun'
      this.setMessage('trafficMode.saveFailed', { detail: messageOf(err) })
      return this.getState()
    }
    this.mode = 'proxy'
    this.emit()
    try {
      await this.opts.systemProxy.setSuppressed(false)
    } catch (err) {
      this.log('warn', `恢复系统代理偏好失败：${messageOf(err)}`)
    }
    return this.getState()
  }

  /** 系统代理开关统一经此队列；TUN 模式下明确拒绝，不静默修改偏好。 */
  setSystemProxy(enabled: boolean): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      if (this.mode === 'tun') {
        throw new Error(this.text('trafficMode.proxyBlocked'))
      }
      return this.opts.systemProxy.setDesired(enabled)
    })
  }

  /** 先切回代理（含恢复与解除抑制），成功后才允许移除 TUN 组件。 */
  uninstallTunHelper(): Promise<TunState> {
    return this.enqueue(async () => {
      this.switching = true
      this.emit()
      try {
        if (this.mode === 'tun') {
          await this.disableTunLocked()
          if (this.getState().mode !== 'proxy') return this.opts.tun.getState()
        }
        return await this.opts.tun.uninstall()
      } finally {
        this.switching = false
        this.emit()
      }
    })
  }

  syncEngine(status: EngineStatus): Promise<void> {
    return this.opts.tun.syncEngine(status)
  }

  suspend(reason: 'screenLocked' | 'systemSleep'): Promise<TunState> {
    return this.opts.tun.suspend(reason)
  }

  resume(): Promise<TunState> {
    return this.opts.tun.resume()
  }

  logout(): Promise<TunState> {
    return this.enqueue(() => this.opts.tun.logout())
  }

  prepareForQuit(): Promise<void> {
    return this.enqueue(() => this.opts.tun.prepareForQuit())
  }

  applySettings(): Promise<void> {
    return this.opts.tun.applySettings()
  }

  private persist(mode: TrafficMode): void {
    const settings = this.opts.settings.load()
    if (settings.trafficMode === mode) return
    this.opts.settings.save({ ...settings, trafficMode: mode })
  }

  private setMessage(key: MessageKey, params?: MessageParams): void {
    this.messageKey = key
    this.messageParams = params
    this.emit()
  }

  private clearMessage(): void {
    this.messageKey = null
    this.messageParams = undefined
  }

  private emit(): void {
    try {
      this.opts.onState(this.getState())
    } catch (err) {
      this.log('warn', `发布接入模式状态失败：${messageOf(err)}`)
    }
  }

  private text(key: MessageKey, params?: MessageParams): string {
    return translate(this.language, key, params)
  }

  private enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = this.chain.then(task, task)
    this.chain = run.then(
      () => undefined,
      () => undefined,
    )
    return run
  }

  private log(level: 'info' | 'warn' | 'error', message: string): void {
    this.opts.log?.(level, message)
  }
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
