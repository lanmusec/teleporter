import os from 'node:os'
import type { EngineStatus } from '../../shared/types'
import {
  DEFAULT_LANGUAGE,
  normalizeLanguage,
  translate,
  type Language,
  type MessageKey,
  type MessageParams,
} from '../../shared/i18n'
import {
  collectEgressCidrs,
  isFakeIpAddress,
  type TunReason,
  type TunState,
  type TunWarning,
} from '../../shared/tun'
import type { SettingsStore } from '../settings'
import {
  TunHelperClientError,
  type TunApplyConfig,
  type TunHelperClientLike,
  type TunHelperHello,
  type TunHelperStatus,
} from './helper-client'
import { TunInstallerError, type TunHelperInstallation, type TunInstallerLike } from './installer'

export interface TunControllerOptions {
  settings: SettingsStore
  installer: TunInstallerLike
  createHelper: () => TunHelperClientLike
  getEngineStatus: () => EngineStatus
  onState: (state: TunState) => void
  appVersion: string
  platform?: NodeJS.Platform
  getLanguage?: () => Language
  log?: (level: 'info' | 'warn' | 'error', message: string) => void
  /** 测试注入；默认读取非回环、非 fake-IP 的 IPv4 接口地址。 */
  getNetworkSignature?: () => string
  networkPollMs?: number
}

export interface TunEnableOptions {
  allowInstall?: boolean
}

interface TunTarget {
  config: TunApplyConfig
  warnings: TunWarning[]
}

type TargetResult =
  | { ok: true; target: TunTarget }
  | { ok: false; reason: TunReason; warnings?: TunWarning[] }

const RECONNECT_DELAY_MS = 5000
const DEFAULT_NETWORK_POLL_MS = 10000
const ACTIVE_PHASES = new Set<TunState['phase']>(['applying', 'active'])

/**
 * TUN 捕获的唯一控制器：串行化用户操作、engine 状态、电源与网络变化，
 * 保证同一时刻最多一个 helper 会话和一个 apply/restore。
 */
export class TunController {
  private readonly supported: boolean
  private chain: Promise<unknown> = Promise.resolve()
  private desired: boolean
  private suspended = false
  private shutDown = false
  private state: TunState
  private helper: TunHelperClientLike | null = null
  private helperVersion: string | undefined
  /** 旧版 helper 拒绝当前协议后置位；下次显式安装/重试会强制换成随应用分发的版本。 */
  private upgradeRequired = false
  private unsubscribeClose: (() => void) | null = null
  private unsubscribeEvent: (() => void) | null = null
  private reconnectTimer: NodeJS.Timeout | null = null
  private networkTimer: NodeJS.Timeout | null = null
  private lastNetworkSignature = ''
  private lastEngineKey = ''
  private activeKey: string | null = null
  private language: Language = DEFAULT_LANGUAGE
  private messageKey: MessageKey | null = null
  private messageParams: MessageParams | undefined

  constructor(private readonly opts: TunControllerOptions) {
    const platform = opts.platform ?? process.platform
    this.supported = platform === 'darwin' || platform === 'win32' || platform === 'linux'
    this.language = normalizeLanguage(opts.getLanguage?.())
    this.desired = opts.settings.load().trafficMode === 'tun'
    this.state = {
      desired: this.desired,
      phase: !this.supported ? 'unsupported' : this.desired ? 'pending' : 'disabled',
    }
  }

  getState(): TunState {
    return { ...this.state }
  }

  setLanguage(language: Language): void {
    this.language = normalizeLanguage(language)
    if (this.messageKey) {
      this.state = { ...this.state, message: this.text(this.messageKey, this.messageParams) }
      this.emit()
    }
  }

  /** 启动时按持久化意图恢复遗留捕获；绝不触发安装或提权。 */
  init(desired: boolean): Promise<TunState> {
    return this.enqueue(async () => {
      this.desired = desired
      this.shutDown = false
      this.suspended = false
      this.state = {
        ...this.state,
        desired,
        reason: undefined,
        conflicts: undefined,
        message: undefined,
        warnings: undefined,
      }
      this.messageKey = null
      this.messageParams = undefined
      if (!this.supported) {
        this.setPhase('unsupported', 'tun.reason.unsupported')
        return this.snapshot()
      }
      if (!desired) {
        this.stopNetworkWatch()
        this.setPhase('disabled')
        return this.snapshot()
      }
      this.startNetworkWatch()
      const installation = await this.opts.installer.connectInstalled().catch((err) => {
        this.log('warn', `查询 TUN 组件失败：${messageOf(err)}`)
        return null
      })
      if (!installation) {
        this.setPhase('pending', 'tun.msg.notInstalled', undefined, 'helperNotInstalled')
        return this.snapshot()
      }
      try {
        await this.connectLocked(installation)
        const st = await this.requireHelper().status()
        if (st.state !== 'disabled') {
          this.log('warn', `恢复上次遗留的 TUN 捕获：${st.state}`)
          const restored = await this.requireHelper().restore()
          if (restored.state === 'conflict') {
            this.setConflict(restored)
            return this.snapshot()
          }
          this.clearActive()
        }
      } catch (err) {
        this.closeHelper()
        this.log('warn', `连接 TUN 组件失败：${messageOf(err)}`)
        this.setPhase('pending', 'tun.msg.disconnected', { detail: messageOf(err) }, connectReason(err))
        this.scheduleReconnect()
        return this.snapshot()
      }
      await this.syncEngineLocked(this.opts.getEngineStatus())
      return this.snapshot()
    })
  }

  /** 用户显式开启或重试；显式操作允许请求一次管理员授权。 */
  enable(options: TunEnableOptions = {}): Promise<TunState> {
    return this.enqueue(() => this.enableLocked(options.allowInstall === true))
  }

  private async enableLocked(allowInstall: boolean): Promise<TunState> {
    this.desired = true
    this.shutDown = false
    this.state.desired = true
    this.emit()
    if (!this.supported) {
      this.setPhase('unsupported', 'tun.reason.unsupported')
      return this.snapshot()
    }
    this.startNetworkWatch()
    if (this.state.phase === 'conflict' && this.helper) {
      await this.restoreForRetryLocked()
      if (this.state.phase === 'conflict' || this.state.phase === 'error') return this.snapshot()
    }
    const status = this.opts.getEngineStatus()
    if (status.state !== 'online') {
      this.setPhase('pending', 'tun.reason.engineOffline', undefined, 'engineOffline')
      return this.snapshot()
    }
    const result = this.computeTarget(status)
    if (!result.ok) {
      if (this.helper && ACTIVE_PHASES.has(this.state.phase)) await this.restoreLocked()
      this.state.warnings = result.warnings
      this.setTargetFailure(result)
      return this.snapshot()
    }
    if (!this.helper) {
      if (allowInstall) {
        await this.installAndConnectLocked()
      } else {
        await this.tryConnectLocked()
      }
      if (!this.helper) return this.snapshot()
    }
    await this.applyLocked(result.target, allowInstall)
    return this.snapshot()
  }

  /** 停止捕获并恢复路由/DNS；恢复未完成时保持 TUN 意图，供上层阻止切回代理。 */
  disable(): Promise<TunState> {
    return this.enqueue(async () => {
      this.desired = false
      this.state.desired = false
      this.suspended = false
      this.stopNetworkWatch()
      this.clearReconnect()
      this.activeKey = null
      this.emit()
      if (!this.helper) {
        if (this.state.phase !== 'unsupported' && this.state.phase !== 'conflict' && this.state.phase !== 'error') {
          this.setPhase('disabled')
        }
        return this.snapshot()
      }
      await this.restoreLocked()
      if (this.state.phase === 'disabled' || this.state.phase === 'pending') {
        this.closeHelper()
        this.clearActive()
        this.setPhase('disabled')
      }
      return this.snapshot()
    })
  }

  /** 锁屏/休眠：恢复网络设置但保留意图，唤醒后重新应用。 */
  suspend(reason: 'screenLocked' | 'systemSleep'): Promise<TunState> {
    return this.enqueue(async () => {
      if (this.suspended) return this.snapshot()
      this.suspended = true
      if (this.helper && ACTIVE_PHASES.has(this.state.phase)) {
        await this.restoreLocked()
      }
      if (!this.desired) {
        if (!this.helper && this.state.phase !== 'conflict') this.setPhase('disabled')
        return this.snapshot()
      }
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error') {
        this.setPhase('suspended', 'tun.msg.suspendedReason', {
          reason:
            reason === 'screenLocked'
              ? this.text('proxy.reason.screenLocked')
              : this.text('proxy.reason.systemSleep'),
        })
      }
      return this.snapshot()
    })
  }

  resume(): Promise<TunState> {
    return this.enqueue(async () => {
      if (!this.suspended) return this.snapshot()
      this.suspended = false
      if (this.state.phase === 'suspended') this.setPhase('pending', 'tun.reason.engineOffline', undefined, 'engineOffline')
      await this.syncEngineLocked(this.opts.getEngineStatus())
      return this.snapshot()
    })
  }

  /** 退出前恢复，失败时断开连接交由 helper lease 兜底。 */
  prepareForQuit(): Promise<void> {
    this.shutDown = true
    this.stopNetworkWatch()
    this.clearReconnect()
    return this.enqueue(async () => {
      if (!this.helper) return
      try {
        await this.helper.restore()
      } catch (err) {
        this.log('warn', `退出前恢复 TUN 捕获失败：${messageOf(err)}`)
      }
      this.closeHelper()
    })
  }

  /** 注销：恢复捕获并释放会话；保留 trafficMode，登录前不重新捕获。 */
  logout(): Promise<TunState> {
    return this.enqueue(async () => {
      this.stopNetworkWatch()
      this.clearReconnect()
      this.suspended = false
      this.activeKey = null
      if (this.helper) {
        await this.restoreLocked()
        if (this.state.phase === 'disabled' || this.state.phase === 'pending') this.closeHelper()
      }
      if (this.shutDown) return this.snapshot()
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error' && this.state.phase !== 'unsupported') {
        if (this.desired) {
          this.setPhase('pending', 'tun.reason.engineOffline', undefined, 'engineOffline')
        } else {
          this.setPhase('disabled')
        }
      }
      return this.snapshot()
    })
  }

  /** 先恢复并清空 journal，再移除特权组件；恢复冲突时拒绝卸载。 */
  uninstall(): Promise<TunState> {
    return this.enqueue(async () => {
      this.desired = false
      this.state.desired = false
      this.suspended = false
      this.stopNetworkWatch()
      this.clearReconnect()
      this.activeKey = null
      this.emit()
      try {
        if (!this.helper) {
          const installation = await this.opts.installer.connectInstalled().catch(() => null)
          if (installation) await this.connectLocked(installation)
        }
        if (this.helper) {
          const st = await this.helper.restore()
          if (st.state === 'conflict') {
            this.setConflict(st)
            return this.snapshot()
          }
          this.closeHelper()
        }
        this.setPhase('installing', 'tun.msg.removing')
        await this.opts.installer.uninstall()
        this.clearActive()
        this.setPhase('disabled', 'tun.msg.removed')
      } catch (err) {
        this.setPhase('error', 'tun.msg.removeFailed', { detail: messageOf(err) })
      }
      return this.snapshot()
    })
  }

  /** engine 状态变化；只在关键输入变化时入队。 */
  syncEngine(status: EngineStatus): Promise<void> {
    if (this.shutDown) return Promise.resolve()
    const key = this.engineKey(status)
    if (key === this.lastEngineKey) return Promise.resolve()
    this.lastEngineKey = key
    return this.enqueue(() => this.syncEngineLocked(status)).catch((err) => {
      this.log('error', `同步 TUN 状态失败：${messageOf(err)}`)
    })
  }

  /** TUN 专用设置变更后，若捕获已生效则原地更新 helper 配置。 */
  applySettings(): Promise<void> {
    if (this.shutDown) return Promise.resolve()
    this.lastEngineKey = ''
    return this.syncEngine(this.opts.getEngineStatus())
  }

  /** 立即检查网络变化；定时器也调用此入口。 */
  checkNetworkChange(): Promise<void> {
    return this.enqueue(() => this.pollNetworkLocked()).catch((err) => {
      this.log('warn', `检查网络变化失败：${messageOf(err)}`)
    })
  }

  private async syncEngineLocked(status: EngineStatus): Promise<void> {
    if (this.shutDown) return
    this.lastEngineKey = this.engineKey(status)
    this.state.socksAddr = status.socks_addr
    this.emit()
    if (!this.supported) {
      this.setPhase('unsupported', 'tun.reason.unsupported')
      return
    }
    if (!this.desired) {
      if (this.helper && ACTIVE_PHASES.has(this.state.phase)) await this.restoreLocked()
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error') this.setPhase('disabled')
      return
    }
    if (this.suspended) {
      if (this.helper && ACTIVE_PHASES.has(this.state.phase)) await this.restoreLocked()
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error') {
        this.setPhase('suspended', 'tun.msg.suspended')
      }
      return
    }
    if (status.state !== 'online') {
      if (this.helper && ACTIVE_PHASES.has(this.state.phase)) await this.restoreLocked()
      if (this.state.phase === 'conflict') return
      this.setPhase('pending', 'tun.reason.engineOffline', undefined, 'engineOffline')
      return
    }
    this.startNetworkWatch()
    const result = this.computeTarget(status)
    if (!result.ok) {
      if (this.helper && ACTIVE_PHASES.has(this.state.phase)) await this.restoreLocked()
      if (this.state.phase === 'conflict') return
      this.setTargetFailure(result)
      return
    }
    const helperWarnings = this.state.warnings?.filter(
      (warning) =>
        warning.code !== 'egressSkipped' &&
        warning.code !== 'egressLimit' &&
        warning.code !== 'udpSingleGateway',
    )
    this.state.warnings = mergeWarnings(result.target.warnings, helperWarnings)
    if (this.state.phase === 'conflict') return
    if (!this.helper) {
      await this.tryConnectLocked()
      if (!this.helper) return
    }
    if (this.activeKey === keyOf(result.target.config) && this.state.phase === 'active') {
      this.state.socksAddr = result.target.config.socks_addr
      this.state.egressCidrs = result.target.config.egress_cidrs
      this.emit()
      return
    }
    await this.applyLocked(result.target, false)
  }

  private computeTarget(status: EngineStatus): TargetResult {
    if (status.state !== 'online') return { ok: false, reason: 'engineOffline' }
    const socks = parseLoopback(status.socks_addr)
    if (!socks) return { ok: false, reason: 'socksUnavailable' }
    const egress = collectEgressCidrs(status.gateways)
    if (egress.cidrs.length === 0) {
      return { ok: false, reason: 'egressEmpty', warnings: egress.warnings }
    }
    const settings = this.opts.settings.load()
    const warnings = [...egress.warnings]
    if (settings.udpEnabled && (status.gateways?.length ?? 0) > 1) {
      warnings.push({ code: 'udpSingleGateway' })
    }
    return {
      ok: true,
      target: {
        config: {
          socks_addr: socks,
          egress_cidrs: egress.cidrs,
          udp_enabled: settings.udpEnabled,
          dns_fallback: settings.tunDnsFallback,
          dns_suffixes: settings.tunDnsSuffixes,
        },
        warnings,
      },
    }
  }

  private setTargetFailure(result: Extract<TargetResult, { ok: false }>): void {
    if (result.reason === 'egressEmpty') {
      this.setPhase('pending', 'tun.reason.egressEmpty', undefined, 'egressEmpty')
      return
    }
    if (result.reason === 'socksUnavailable') {
      this.setPhase('error', 'tun.reason.socksUnavailable', undefined, 'socksUnavailable')
      return
    }
    if (result.reason === 'engineOffline') {
      this.setPhase('pending', 'tun.reason.engineOffline', undefined, 'engineOffline')
      return
    }
    this.setPhase('error', 'tun.reason.unknown', undefined, result.reason)
  }

  private async tryConnectLocked(): Promise<boolean> {
    const installation = await this.opts.installer.connectInstalled().catch((err) => {
      this.log('warn', `查询 TUN 组件失败：${messageOf(err)}`)
      return null
    })
    if (!installation) {
      this.setPhase('pending', 'tun.msg.notInstalled', undefined, 'helperNotInstalled')
      return false
    }
    try {
      await this.connectLocked(installation)
      return true
    } catch (err) {
      this.closeHelper()
      this.log('warn', `连接 TUN 组件失败：${messageOf(err)}`)
      this.setPhase('pending', 'tun.msg.disconnected', { detail: messageOf(err) }, connectReason(err))
      this.scheduleReconnect()
      return false
    }
  }

  private async installAndConnectLocked(): Promise<void> {
    this.setPhase('installing', 'tun.msg.installing')
    try {
      let installation = await this.opts.installer.ensureInstalled(
        this.upgradeRequired ? { force: true } : undefined,
      )
      if (this.shutDown || !this.desired) return
      try {
        await this.connectLocked(installation)
      } catch (err) {
        // 应用刚升级而系统里仍是旧 helper：同一次显式操作内更换组件并重连。
        if (!(err instanceof TunHelperClientError) || err.code !== 'protocol_mismatch') throw err
        this.upgradeRequired = true
        installation = await this.opts.installer.ensureInstalled({ force: true })
        if (this.shutDown || !this.desired) return
        await this.connectLocked(installation)
      }
    } catch (err) {
      this.closeHelper()
      this.log('error', `安装 TUN 组件失败：${messageOf(err)}`)
      const reason: TunReason | undefined =
        err instanceof TunInstallerError ? 'permissionDenied' : undefined
      this.setPhase('error', 'tun.msg.installFailed', { detail: messageOf(err) }, reason)
    }
  }

  private async applyLocked(target: TunTarget, allowInstall: boolean): Promise<void> {
    if (this.shutDown || !this.desired || this.suspended) return
    if (!this.helper) {
      if (allowInstall) await this.installAndConnectLocked()
      else await this.tryConnectLocked()
      if (!this.helper) return
    }
    const helper = this.requireHelper()
    this.setPhase('applying', 'tun.msg.applying')
    try {
      const st = await this.applyWithConflictRecovery(helper, target.config)
      if (st.state === 'conflict') {
        this.setConflict(st, target.warnings)
        return
      }
      if (st.state !== 'active') {
        this.activeKey = null
        if (st.message) {
          this.setPhaseRaw('error', st.message)
        } else {
          this.setPhase('error', 'tun.msg.applyNotActive', { state: st.state })
        }
        return
      }
      this.activeKey = keyOf(target.config)
      this.messageKey = null
      this.messageParams = undefined
      this.setState({
        phase: 'active',
        desired: this.desired,
        message: undefined,
        reason: undefined,
        conflicts: undefined,
        warnings: mergeWarnings(target.warnings, st.warnings),
        helperVersion: this.helperVersion ?? st.version,
        interfaceName: st.interface,
        socksAddr: target.config.socks_addr,
        egressCidrs: target.config.egress_cidrs,
        fakeIpCidr: st.fake_ip_cidr,
        dnsAddr: st.dns_addr,
      })
    } catch (err) {
      this.activeKey = null
      const recovered = await this.recoverConflictLocked(helper)
      if (recovered) return
      const reason = errorReason(err)
      this.setPhase('error', 'tun.msg.applyFailed', { detail: messageOf(err) }, reason)
    }
  }

  private async applyWithConflictRecovery(
    helper: TunHelperClientLike,
    config: TunApplyConfig,
  ): Promise<TunHelperStatus> {
    try {
      return await helper.apply(config)
    } catch (err) {
      if (!(err instanceof TunHelperClientError) || err.code !== 'restore_required') throw err
      const restored = await helper.restore()
      if (restored.state === 'conflict') return restored
      if (restored.state !== 'disabled' && restored.state !== 'active') {
        throw new TunHelperClientError(
          'restore_required',
          restored.message ?? `restore finished in ${restored.state}`,
        )
      }
      return await helper.apply(config)
    }
  }

  /** apply 报错后查询 journal；仍为 conflict 时只报告，不覆盖外部改动。 */
  private async recoverConflictLocked(helper: TunHelperClientLike): Promise<boolean> {
    try {
      const st = await helper.status()
      if (st.state === 'conflict') {
        this.setConflict(st)
        return true
      }
    } catch {
      // 连接已断时由 onClose 处理
    }
    return false
  }

  private async restoreLocked(): Promise<void> {
    if (!this.helper) {
      if (this.state.phase !== 'conflict' && this.state.phase !== 'error') {
        this.setPhase(this.desired ? 'pending' : 'disabled')
      }
      return
    }
    this.activeKey = null
    this.setPhase('restoring', 'tun.msg.restoring')
    try {
      const st = await this.requireHelper().restore()
      if (st.state === 'conflict') {
        this.setConflict(st)
        return
      }
      if (st.state !== 'disabled') {
        this.setPhase('error', 'tun.msg.restoreFailed', { detail: st.message ?? st.state })
        return
      }
      this.clearActive()
      this.setPhase(this.desired ? 'pending' : 'disabled')
    } catch (err) {
      this.setPhase('error', 'tun.msg.restoreFailed', { detail: messageOf(err) })
    }
  }

  private async restoreForRetryLocked(): Promise<void> {
    await this.restoreLocked()
    if (this.state.phase === 'pending' || this.state.phase === 'disabled') {
      // 冲突已解除；保留 helper 会话供后续 apply 使用。
      this.setPhase(this.desired ? 'pending' : 'disabled')
    }
  }

  private async connectLocked(installation: TunHelperInstallation): Promise<void> {
    this.closeHelper()
    const helper = this.opts.createHelper()
    let info: TunHelperHello
    try {
      info = await helper.connect(installation.endpoint, installation.token, this.opts.appVersion)
    } catch (err) {
      helper.close()
      if (err instanceof TunHelperClientError && err.code === 'protocol_mismatch') {
        this.upgradeRequired = true
      }
      throw err
    }
    this.unsubscribeClose = helper.onClose(() => this.handleHelperClosed(helper))
    this.unsubscribeEvent = helper.onEvent((event, data) => this.handleHelperEvent(helper, event, data))
    this.helper = helper
    this.upgradeRequired = false
    this.helperVersion = info.version
    this.setState({ helperVersion: info.version })
    this.log('info', `TUN 组件已连接：${info.version}`)
  }

  private handleHelperEvent(
    helper: TunHelperClientLike,
    event: string,
    data: unknown,
  ): void {
    if (this.helper !== helper || this.shutDown || event !== 'state.changed') return
    const status = data as TunHelperStatus | null
    if (!status || typeof status !== 'object') return
    if (status.state === 'conflict') {
      this.setConflict(status)
      return
    }
    if (status.state === 'active') {
      this.setState({ warnings: mergeWarnings(this.state.warnings, status.warnings) })
    }
  }

  private handleHelperClosed(helper: TunHelperClientLike): void {
    if (this.helper !== helper) return
    this.helper = null
    this.helperVersion = undefined
    this.activeKey = null
    this.unsubscribeClose?.()
    this.unsubscribeClose = null
    this.unsubscribeEvent?.()
    this.unsubscribeEvent = null
    this.log('warn', 'TUN 组件连接已断开')
    if (!this.shutDown && ACTIVE_PHASES.has(this.state.phase)) {
      this.setPhase('pending', 'tun.msg.disconnected', undefined, 'helperUnavailable')
    } else if (!this.shutDown && this.state.phase === 'restoring') {
      this.setPhase('pending', 'tun.msg.disconnected', undefined, 'helperUnavailable')
    }
    this.scheduleReconnect()
  }

  private closeHelper(): void {
    const helper = this.helper
    this.activeKey = null
    this.unsubscribeClose?.()
    this.unsubscribeClose = null
    this.unsubscribeEvent?.()
    this.unsubscribeEvent = null
    this.helper = null
    this.helperVersion = undefined
    if (helper) helper.close()
  }

  private requireHelper(): TunHelperClientLike {
    if (!this.helper) throw new Error(this.text('tun.msg.notConnected'))
    return this.helper
  }

  private scheduleReconnect(): void {
    if (
      this.reconnectTimer ||
      this.shutDown ||
      !this.desired ||
      this.suspended ||
      !this.supported ||
      this.helper
    ) {
      return
    }
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      void this.enqueue(async () => {
        if (this.shutDown || !this.desired || this.suspended || this.helper) return
        const installation = await this.opts.installer.connectInstalled().catch(() => null)
        if (!installation) {
          this.scheduleReconnect()
          return
        }
        try {
          await this.connectLocked(installation)
        } catch (err) {
          this.log('warn', `重连 TUN 组件失败：${messageOf(err)}`)
          this.scheduleReconnect()
          return
        }
        await this.syncEngineLocked(this.opts.getEngineStatus())
      }).catch((err) => {
        this.log('warn', `重连 TUN 组件失败：${messageOf(err)}`)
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

  private startNetworkWatch(): void {
    if (!this.supported || this.networkTimer || this.shutDown) return
    this.lastNetworkSignature = this.networkSignature()
    this.networkTimer = setInterval(() => {
      void this.enqueue(() => this.pollNetworkLocked()).catch((err) => {
        this.log('warn', `检查网络变化失败：${messageOf(err)}`)
      })
    }, this.opts.networkPollMs ?? DEFAULT_NETWORK_POLL_MS)
    this.networkTimer.unref?.()
  }

  private stopNetworkWatch(): void {
    if (this.networkTimer) {
      clearInterval(this.networkTimer)
      this.networkTimer = null
    }
  }

  private networkSignature(): string {
    if (this.opts.getNetworkSignature) return this.opts.getNetworkSignature()
    const entries: string[] = []
    for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
      for (const addr of addrs ?? []) {
        if (addr.family !== 'IPv4' || addr.internal) continue
        if (isFakeIpAddress(addr.address)) continue
        entries.push(`${name}:${addr.address}/${addr.netmask}`)
      }
    }
    return entries.sort().join('|')
  }

  private async pollNetworkLocked(): Promise<void> {
    const signature = this.networkSignature()
    if (signature === this.lastNetworkSignature) return
    this.lastNetworkSignature = signature
    if (this.shutDown || !this.desired || this.suspended) return
    if (this.state.phase === 'conflict' || this.state.phase === 'error') return
    if (!this.helper) {
      await this.syncEngineLocked(this.opts.getEngineStatus())
      return
    }
    if (!ACTIVE_PHASES.has(this.state.phase)) {
      await this.syncEngineLocked(this.opts.getEngineStatus())
      return
    }
    this.log('info', '检测到网络变化，重新应用 TUN 捕获')
    this.activeKey = null
    this.setPhase('applying', 'tun.msg.networkChanged', undefined, 'networkChanged')
    try {
      const st = await this.helper.restore()
      if (st.state === 'conflict') {
        this.setConflict(st)
        return
      }
    } catch (err) {
      this.setPhase('error', 'tun.msg.restoreFailed', { detail: messageOf(err) })
      return
    }
    await this.syncEngineLocked(this.opts.getEngineStatus())
  }

  private engineKey(status: EngineStatus): string {
    const target = this.computeTarget(status)
    return JSON.stringify({
      state: status.state,
      sock: status.socks_addr ?? '',
      target: target.ok ? target.target.config : { reason: target.reason },
    })
  }

  private setConflict(status: TunHelperStatus, extraWarnings?: TunWarning[]): void {
    const conflicts = status.conflicts ?? []
    const warnings = mergeWarnings(extraWarnings, status.warnings)
    this.messageKey = null
    this.messageParams = undefined
    if (conflicts.length > 0) {
      this.setState({
        phase: 'conflict',
        desired: this.desired,
        reason: undefined,
        conflicts,
        warnings,
        message: this.text('tun.msg.conflictDetails', { details: conflicts.join('; ') }),
        interfaceName: undefined,
        egressCidrs: undefined,
        fakeIpCidr: undefined,
        dnsAddr: undefined,
      })
    } else if (status.message) {
      this.setState({
        phase: 'conflict',
        desired: this.desired,
        reason: undefined,
        conflicts,
        warnings,
        message: status.message,
        interfaceName: undefined,
        egressCidrs: undefined,
        fakeIpCidr: undefined,
        dnsAddr: undefined,
      })
    } else {
      this.setPhase('conflict', 'tun.msg.conflict')
      this.setState({ conflicts, warnings })
    }
  }

  private setPhase(
    phase: TunState['phase'],
    key?: MessageKey,
    params?: MessageParams,
    reason?: TunReason,
  ): void {
    this.messageKey = key ?? null
    this.messageParams = params
    const keepsCapture = phase === 'applying' || phase === 'active'
    this.setState({
      phase,
      desired: this.desired,
      message: key ? this.text(key, params) : undefined,
      reason,
      ...(keepsCapture
        ? {}
        : {
            interfaceName: undefined,
            egressCidrs: undefined,
            fakeIpCidr: undefined,
            dnsAddr: undefined,
          }),
    })
  }

  private setPhaseRaw(phase: TunState['phase'], message: string): void {
    this.messageKey = null
    this.messageParams = undefined
    this.setState({ phase, desired: this.desired, message, reason: undefined })
  }

  private clearActive(): void {
    this.activeKey = null
    this.setState({
      warnings: undefined,
      conflicts: undefined,
      interfaceName: undefined,
      egressCidrs: undefined,
      fakeIpCidr: undefined,
      dnsAddr: undefined,
    })
  }

  private setState(patch: Partial<TunState>): void {
    this.state = { ...this.state, ...patch }
    this.emit()
  }

  private emit(): void {
    try {
      this.opts.onState(this.snapshot())
    } catch (err) {
      this.log('warn', `发布 TUN 状态失败：${messageOf(err)}`)
    }
  }

  private snapshot(): TunState {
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

  private text(key: MessageKey, params?: MessageParams): string {
    return translate(this.language, key, params)
  }

  private log(level: 'info' | 'warn' | 'error', message: string): void {
    this.opts.log?.(level, message)
  }
}

function parseLoopback(addr: string | undefined): string | null {
  if (!addr) return null
  const match = /^127\.0\.0\.1:(\d{1,5})$/.exec(addr)
  if (!match) return null
  const port = Number(match[1])
  return port >= 1 && port <= 65535 ? `127.0.0.1:${port}` : null
}

function keyOf(config: TunApplyConfig): string {
  return JSON.stringify(config)
}

function mergeWarnings(a?: TunWarning[], b?: TunWarning[]): TunWarning[] {
  const seen = new Set<string>()
  const out: TunWarning[] = []
  for (const warning of [...(a ?? []), ...(b ?? [])]) {
    const key = `${warning.code}\u0000${warning.detail ?? ''}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(warning)
  }
  return out
}

function connectReason(err: unknown): TunReason {
  if (!(err instanceof TunHelperClientError)) return 'helperUnavailable'
  switch (err.code) {
    case 'protocol_mismatch':
      return 'protocolMismatch'
    case 'unauthorized':
    case 'permission_denied':
      return 'permissionDenied'
    case 'busy':
    case 'connect_failed':
    case 'connect_timeout':
    case 'helper_not_running':
      return 'helperUnavailable'
    default:
      return 'helperUnavailable'
  }
}

function errorReason(err: unknown): TunReason | undefined {
  if (!(err instanceof TunHelperClientError)) return undefined
  switch (err.code) {
    case 'permission_denied':
      return 'permissionDenied'
    case 'protocol_mismatch':
      return 'protocolMismatch'
    case 'pool_conflict':
      return 'poolConflict'
    case 'route_conflict':
      return 'routeConflict'
    case 'dns_conflict':
      return 'dnsConflict'
    case 'local_subnet_overlap':
      return 'localSubnetOverlap'
    case 'unauthorized':
      return 'permissionDenied'
    case 'busy':
    case 'helper_closed':
    case 'helper_not_running':
      return 'helperUnavailable'
    default:
      return undefined
  }
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
