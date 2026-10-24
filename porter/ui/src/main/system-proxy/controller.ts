import type { EngineStatus, SystemProxyPhase, SystemProxyState } from '../../shared/types'
import type { SettingsStore } from '../settings'
import type { HelperClientLike, HelperHello, HelperStatus, HelperTarget } from './helper-client'
import type { HelperInstallerLike } from './installer'

export interface SystemProxyControllerOptions {
  settings: SettingsStore
  installer: HelperInstallerLike
  createHelper: () => HelperClientLike
  getEngineStatus: () => EngineStatus
  onState: (state: SystemProxyState) => void
  appVersion: string
  platform?: NodeJS.Platform
  log?: (level: 'info' | 'warn' | 'error', message: string) => void
}

const RECONNECT_DELAY_MS = 5000

/**
 * 系统代理状态的唯一写入口：串行化用户开关、engine 状态、锁屏/休眠事件，
 * 保证任意时刻最多一个 helper 会话和一个 apply/restore 操作。
 */
export class SystemProxyController {
  private readonly supported: boolean
  private chain: Promise<unknown> = Promise.resolve()
  private desired: boolean
  private state: SystemProxyState
  private helper: HelperClientLike | null = null
  private helperInfo: HelperHello | null = null
  private unsubscribeClose: (() => void) | null = null
  private unsubscribeEvent: (() => void) | null = null
  private activeTarget: HelperTarget | null = null
  private suspended = false
  private shutDown = false
  private reconnectTimer: NodeJS.Timeout | null = null
  private lastEngineKey = ''

  constructor(private readonly opts: SystemProxyControllerOptions) {
    const platform = opts.platform ?? process.platform
    this.supported = platform === 'darwin' || platform === 'win32' || platform === 'linux'
    this.desired = opts.settings.load().systemProxyEnabled === true
    this.state = {
      desired: this.desired,
      phase: !this.supported ? 'unsupported' : this.desired ? 'pending' : 'disabled',
    }
  }

  getState(): SystemProxyState {
    return { ...this.state }
  }

  /** 启动时先恢复上次崩溃/退出遗留的系统代理，再开始服务。 */
  init(): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      const status = this.opts.getEngineStatus()
      this.desired = this.opts.settings.load().systemProxyEnabled === true
      this.state = {
        ...this.state,
        desired: this.desired,
        helperVersion: undefined,
        message: undefined,
        httpAddr: status.http_addr,
        socksAddr: status.socks_addr,
      }
      this.emit()
      if (!this.supported) {
        this.setPhase('unsupported', '当前平台不支持自动配置系统代理')
        return this.snapshot()
      }

      // 无论偏好开关状态，只要组件已安装就先连接并清掉上次遗留的代理设置。
      const installation = await this.opts.installer.connectInstalled().catch((err) => {
        this.log('warn', `查询系统代理组件失败：${messageOf(err)}`)
        return null
      })
      if (!installation) {
        if (this.desired) {
          this.setPhase('pending', '系统代理组件未运行；连接后将重新安装')
        } else {
          this.setPhase('disabled')
        }
        return this.snapshot()
      }
      try {
        await this.connectLocked(installation)
        const st = await this.requireHelper().status()
        if (st.state !== 'disabled') {
          this.log('warn', `恢复上次遗留的系统代理状态：${st.state}`)
          const restored = await this.requireHelper().restore()
          if (restored.state === 'conflict') {
            this.setPhase('conflict', conflictMessage(restored))
            if (!this.desired) this.closeHelper()
            return this.snapshot()
          }
        }
      } catch (err) {
        this.closeHelper()
        this.log('warn', `连接系统代理组件失败：${messageOf(err)}`)
        if (this.desired) {
          this.setPhase('pending', `系统代理组件不可用：${messageOf(err)}`)
          this.scheduleReconnect()
        } else {
          this.setPhase('disabled')
        }
        return this.snapshot()
      }
      if (!this.desired) {
        this.closeHelper()
        this.setPhase('disabled')
        return this.snapshot()
      }
      await this.syncEngineLocked(status)
      return this.snapshot()
    })
  }

  /** 用户开关；唯一接受布尔值的入口。 */
  setDesired(enabled: boolean): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      if (!this.supported) {
        this.setPhase('unsupported', '当前平台不支持自动配置系统代理')
        return this.snapshot()
      }
      if (this.desired === enabled) {
        if (enabled) await this.syncEngineLocked(this.opts.getEngineStatus())
        return this.snapshot()
      }
      this.desired = enabled
      this.persistDesired(enabled)
      this.state.desired = enabled
      this.emit()
      if (!enabled) {
        this.clearReconnect()
        if (this.helper) await this.restoreLocked()
        if (this.state.phase !== 'conflict' && this.state.phase !== 'error') this.setPhase('disabled')
        return this.snapshot()
      }

      if (this.state.phase === 'conflict') {
        // 外部程序改过代理：先尝试清掉残留日志，冲突未解决时保持不动。
        if (this.helper) await this.restoreLocked()
        if (this.state.phase === 'conflict') return this.snapshot()
      }
      if (this.state.phase === 'error') this.setPhase('pending')
      await this.syncEngineLocked(this.opts.getEngineStatus())
      return this.snapshot()
    })
  }

  /** engine 状态变化；只在状态/地址变化时入队。 */
  syncEngine(status: EngineStatus): Promise<void> {
    if (this.shutDown) return Promise.resolve()
    const key = engineKey(status)
    if (key === this.lastEngineKey) return Promise.resolve()
    this.lastEngineKey = key
    return this.enqueue(() => this.syncEngineLocked(status)).catch((err) => {
      this.log('error', `同步系统代理状态失败：${messageOf(err)}`)
    })
  }

  /** 锁屏或休眠：恢复用户原有设置，但保留 desired 以便解锁后重开。 */
  suspend(reason: string): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      if (this.suspended) return this.snapshot()
      this.suspended = true
      if (this.helper && (this.state.phase === 'active' || this.state.phase === 'enabling')) {
        await this.restoreLocked()
      }
      if (this.state.phase !== 'conflict') {
        this.setPhase(this.desired ? 'pending' : 'disabled', this.desired ? `${reason}，已临时恢复系统代理` : undefined)
      }
      return this.snapshot()
    })
  }

  resume(): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      if (!this.suspended) return this.snapshot()
      this.suspended = false
      await this.syncEngineLocked(this.opts.getEngineStatus())
      return this.snapshot()
    })
  }

  /** 真正退出前调用；失败时关闭连接，让 helper 在 lease 超时后自行恢复。 */
  prepareForQuit(): Promise<void> {
    this.shutDown = true
    this.clearReconnect()
    return this.enqueue(async () => {
      if (!this.helper) return
      try {
        await this.helper.restore()
      } catch (err) {
        this.log('warn', `退出前恢复系统代理失败：${messageOf(err)}`)
      }
      this.closeHelper()
    })
  }

  /** 退出登录：恢复系统代理并断开 helper，即使用户偏好为开也不会在重登前自动重开。 */
  logout(): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      this.desired = false
      this.persistDesired(false)
      this.state.desired = false
      this.suspended = false
      this.clearReconnect()
      if (this.helper) {
        await this.restoreLocked()
        this.closeHelper()
      }
      // restoreLocked 已按失败原因设置 conflict/error；其余过渡态统一回到 disabled。
      if (
        this.state.phase !== 'unsupported' &&
        this.state.phase !== 'conflict' &&
        this.state.phase !== 'error'
      ) {
        this.setPhase('disabled')
      }
      return this.snapshot()
    })
  }

  uninstall(): Promise<SystemProxyState> {
    return this.enqueue(async () => {
      this.desired = false
      this.persistDesired(false)
      this.state.desired = false
      this.clearReconnect()
      if (this.helper) {
        try {
          await this.helper.restore()
        } catch (err) {
          this.log('warn', `移除前恢复系统代理失败：${messageOf(err)}`)
        }
        this.closeHelper()
      }
      try {
        await this.opts.installer.uninstall()
      } catch (err) {
        this.setPhase('error', `移除系统代理组件失败：${messageOf(err)}`)
        return this.snapshot()
      }
      this.activeTarget = null
      this.setState({ phase: 'disabled', message: '系统代理组件已移除', helperVersion: undefined })
      return this.snapshot()
    })
  }

  private async syncEngineLocked(status: EngineStatus): Promise<void> {
    if (this.shutDown) return
    this.lastEngineKey = engineKey(status)
    this.state.httpAddr = status.http_addr
    this.state.socksAddr = status.socks_addr
    this.emit()
    if (!this.supported) {
      this.setPhase('unsupported', '当前平台不支持自动配置系统代理')
      return
    }

    const online = status.state === 'online'
    const target = online ? targetFromStatus(status) : null

    if (this.suspended) {
      if (this.helper && (this.state.phase === 'active' || this.state.phase === 'enabling')) {
        await this.restoreLocked()
      }
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error') {
        this.setPhase(this.desired ? 'pending' : 'disabled', this.desired ? '锁屏或休眠期间已临时恢复系统代理' : undefined)
      }
      return
    }

    if (!online) {
      if (this.helper && (this.state.phase === 'active' || this.state.phase === 'enabling')) {
        await this.restoreLocked()
      }
      if (this.state.phase === 'conflict') return
      if (this.state.phase === 'error' && !this.desired) return
      this.setPhase(this.desired ? 'pending' : 'disabled', this.desired ? '连接后自动开启' : undefined)
      return
    }

    if (!target) {
      if (this.helper && (this.state.phase === 'active' || this.state.phase === 'enabling')) {
        await this.restoreLocked()
      }
      if (this.desired) {
        this.setPhase('error', '系统代理仅支持 127.0.0.1:<port> 的 IPv4 本地监听地址')
      } else {
        this.setPhase('disabled')
      }
      return
    }

    if (!this.desired) {
      if (this.helper && (this.state.phase === 'active' || this.state.phase === 'enabling')) {
        await this.restoreLocked()
      }
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error') this.setPhase('disabled')
      return
    }

    if (this.state.phase === 'conflict') return
    if (this.state.phase === 'active') {
      if (sameTarget(this.activeTarget, target)) return
      await this.restoreLocked()
      if (!this.desired) return
    }
    // snapshot() 阻止 TS 沿用上面的 active 收窄：restore 后 phase 可能已变化。
    const phase = this.snapshot().phase
    if (phase === 'pending' || phase === 'disabled' || phase === 'error') {
      await this.applyLocked(target)
    }
  }

  private async applyLocked(target: HelperTarget): Promise<void> {
    if (this.shutDown) return
    let helper = this.helper
    if (!helper) {
      this.setPhase('installing', '正在安装系统代理组件…')
      try {
        const installation = await this.opts.installer.ensureInstalled()
        if (this.shutDown) return
        await this.connectLocked(installation)
        helper = this.requireHelper()
      } catch (err) {
        // 首次安装失败/取消授权：回滚意图，避免每次启动都重复弹窗。
        this.desired = false
        this.persistDesired(false)
        this.state.desired = false
        this.closeHelper()
        this.log('error', `安装系统代理组件失败：${messageOf(err)}`)
        this.setPhase('error', `安装系统代理组件失败：${messageOf(err)}`)
        return
      }
    }

    this.setPhase('enabling')
    try {
      const st = await helper.apply(target)
      if (st.state === 'conflict') {
        this.activeTarget = null
        this.setPhase('conflict', conflictMessage(st))
        return
      }
      if (st.state !== 'active') {
        this.activeTarget = null
        this.setPhase('error', st.message || `系统代理未生效（${st.state}）`)
        return
      }
      this.activeTarget = target
      this.setState({
        phase: 'active',
        desired: this.desired,
        message: undefined,
        helperVersion: this.helperInfo?.version ?? st.version,
        httpAddr: target.http_addr,
        socksAddr: target.socks_addr,
      })
    } catch (err) {
      this.activeTarget = null
      this.setPhase('error', `开启系统代理失败：${messageOf(err)}`)
    }
  }

  private async restoreLocked(): Promise<void> {
    this.activeTarget = null
    if (!this.helper) {
      if (this.state.phase !== 'conflict') this.setPhase(this.desired ? 'pending' : 'disabled')
      return
    }
    this.setPhase('restoring')
    try {
      const st = await this.requireHelper().restore()
      if (st.state === 'conflict') {
        this.setPhase('conflict', conflictMessage(st))
        return
      }
      this.setPhase(this.desired ? 'pending' : 'disabled')
    } catch (err) {
      this.setPhase('error', `恢复系统代理失败：${messageOf(err)}`)
    }
  }

  private async connectLocked(installation: { endpoint: string; token: string }): Promise<void> {
    this.closeHelper()
    const helper = this.opts.createHelper()
    let info: HelperHello
    try {
      info = await helper.connect(installation.endpoint, installation.token, this.opts.appVersion)
    } catch (err) {
      helper.close()
      throw err
    }
    const unsubscribe = helper.onClose(() => this.handleHelperClosed(helper))
    const unsubscribeEvent = helper.onEvent((event) => this.handleHelperEvent(helper, event))
    this.helper = helper
    this.unsubscribeClose = unsubscribe
    this.unsubscribeEvent = unsubscribeEvent
    this.helperInfo = info
    this.setState({ helperVersion: info.version })
    this.log('info', `系统代理组件已连接：${info.version}`)
  }

  /** Linux helper 通过 D-Bus 转发的 GNOME 锁屏/解锁事件。 */
  private handleHelperEvent(helper: HelperClientLike, event: string): void {
    if (this.helper !== helper || this.shutDown) return
    if (event === 'screen.lock') {
      void this.suspend('屏幕已锁定').catch((err) => {
        this.log('warn', `处理锁屏事件失败：${messageOf(err)}`)
      })
    } else if (event === 'screen.unlock') {
      void this.resume().catch((err) => {
        this.log('warn', `处理解锁事件失败：${messageOf(err)}`)
      })
    }
  }

  private handleHelperClosed(helper: HelperClientLike): void {
    if (this.helper !== helper) return
    this.helper = null
    this.helperInfo = null
    this.activeTarget = null
    this.unsubscribeClose?.()
    this.unsubscribeClose = null
    this.unsubscribeEvent?.()
    this.unsubscribeEvent = null
    this.log('warn', '系统代理组件连接已断开')
    if (
      this.state.phase === 'active' ||
      this.state.phase === 'enabling' ||
      this.state.phase === 'restoring'
    ) {
      this.setPhase(this.desired ? 'pending' : 'disabled', '系统代理组件已断开，正在重连')
    }
    this.scheduleReconnect()
  }

  private closeHelper(): void {
    const helper = this.helper
    if (!helper) {
      this.unsubscribeClose?.()
      this.unsubscribeClose = null
      this.unsubscribeEvent?.()
      this.unsubscribeEvent = null
      return
    }
    this.helper = null
    this.helperInfo = null
    this.unsubscribeClose?.()
    this.unsubscribeClose = null
    this.unsubscribeEvent?.()
    this.unsubscribeEvent = null
    helper.close()
  }

  private requireHelper(): HelperClientLike {
    if (!this.helper) throw new Error('系统代理组件未连接')
    return this.helper
  }

  private scheduleReconnect(): void {
    if (this.reconnectTimer || this.shutDown || !this.desired || !this.supported) return
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      void this.enqueue(async () => {
        if (this.shutDown || !this.desired || this.helper) return
        const installation = await this.opts.installer.connectInstalled().catch(() => null)
        if (!installation) {
          this.scheduleReconnect()
          return
        }
        try {
          await this.connectLocked(installation)
        } catch (err) {
          this.log('warn', `重连系统代理组件失败：${messageOf(err)}`)
          this.scheduleReconnect()
          return
        }
        await this.syncEngineLocked(this.opts.getEngineStatus())
      }).catch((err) => {
        this.log('warn', `重连系统代理组件失败：${messageOf(err)}`)
        this.scheduleReconnect()
      })
    }, RECONNECT_DELAY_MS)
    this.reconnectTimer.unref?.()
  }

  private clearReconnect(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer)
      this.reconnectTimer = null
    }
  }

  private persistDesired(enabled: boolean): void {
    try {
      const settings = this.opts.settings.load()
      if (settings.systemProxyEnabled !== enabled) {
        this.opts.settings.save({ ...settings, systemProxyEnabled: enabled })
      }
    } catch (err) {
      this.log('warn', `保存系统代理偏好失败：${messageOf(err)}`)
    }
  }

  private setPhase(phase: SystemProxyPhase, message?: string): void {
    this.setState({ phase, message })
  }

  private setState(patch: Partial<SystemProxyState>): void {
    this.state = { ...this.state, ...patch }
    this.emit()
  }

  private emit(): void {
    try {
      this.opts.onState(this.snapshot())
    } catch (err) {
      this.log('warn', `发布系统代理状态失败：${messageOf(err)}`)
    }
  }

  private snapshot(): SystemProxyState {
    return { ...this.state }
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

export function targetFromStatus(status: EngineStatus): HelperTarget | null {
  if (status.state !== 'online') return null
  const httpPort = parseLoopbackIPv4(status.http_addr)
  const socksPort = parseLoopbackIPv4(status.socks_addr)
  if (!httpPort || !socksPort) return null
  return { http_addr: `127.0.0.1:${httpPort}`, socks_addr: `127.0.0.1:${socksPort}` }
}

export function parseLoopbackIPv4(addr: string | undefined): number | null {
  if (!addr) return null
  const match = /^127\.0\.0\.1:(\d{1,5})$/.exec(addr)
  if (!match) return null
  const port = Number(match[1])
  return port >= 1 && port <= 65535 ? port : null
}

function sameTarget(a: HelperTarget | null, b: HelperTarget): boolean {
  return a?.http_addr === b.http_addr && a?.socks_addr === b.socks_addr
}

function engineKey(status: EngineStatus): string {
  return `${status.state}|${status.http_addr ?? ''}|${status.socks_addr ?? ''}`
}

function conflictMessage(status: HelperStatus): string {
  const details = status.conflicts?.length ? `：${status.conflicts.join('；')}` : ''
  return `检测到其他程序修改了系统代理，已保留用户设置${details}`
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
