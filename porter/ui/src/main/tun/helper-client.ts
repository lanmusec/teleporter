import { EventEmitter } from 'node:events'
import net from 'node:net'
import { FrameDecoder, encodeFrame } from '../../ipc/frame'
import { classifyMessage, makeRequest } from '../../ipc/protocol'
import type { TunWarning } from '../../shared/tun'

/** 必须与 net-helper model.ProtocolVersion 一致。 */
export const TUN_HELPER_PROTOCOL_VERSION = '1'
export const TUN_HELPER_HEARTBEAT_MS = 5000

export interface TunApplyConfig {
  socks_addr: string
  egress_cidrs: string[]
  udp_enabled: boolean
  dns_fallback: boolean
  dns_suffixes: string[]
}

export type TunHelperState = 'disabled' | 'applying' | 'active' | 'conflict'

export interface TunHelperStatus {
  version: string
  protocol_version: string
  platform: string
  state: TunHelperState
  config?: TunApplyConfig
  interface?: string
  routes?: string[]
  dns?: string[]
  warnings?: TunWarning[]
  conflicts?: string[]
  stats?: unknown
  message?: string
  fake_ip_cidr: string
  tun_address: string
  dns_addr: string
  mtu: number
}

export interface TunHelperHello {
  protocol_version: string
  version: string
  platform: string
  peer?: string
  fake_ip_cidr: string
  tun_address: string
  dns_addr: string
  mtu: number
}

export class TunHelperClientError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message)
    this.name = 'TunHelperClientError'
  }
}

export interface TunHelperClientLike {
  connect(endpoint: string, token: string, appVersion: string): Promise<TunHelperHello>
  apply(config: TunApplyConfig): Promise<TunHelperStatus>
  restore(): Promise<TunHelperStatus>
  status(): Promise<TunHelperStatus>
  close(): void
  onClose(listener: () => void): () => void
  onEvent(listener: (event: string, data: unknown) => void): () => void
}

interface Pending {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
  timer: NodeJS.Timeout
}

/** 上一次会话释放与新 hello 之间可能有短暂窗口。 */
const BUSY_RETRY_DELAYS_MS = [50, 100, 150, 200, 250]

/** 与 tporter-net-helper 之间的 JSON-RPC 客户端；发起心跳并感知断连。 */
export class TunHelperClient extends EventEmitter implements TunHelperClientLike {
  private socket: net.Socket | null = null
  private decoder = new FrameDecoder()
  private pending = new Map<number, Pending>()
  private nextID = 1
  private heartbeat: NodeJS.Timeout | null = null
  private closed = true

  get connected(): boolean {
    return !this.closed && this.socket !== null
  }

  async connect(
    endpoint: string,
    token: string,
    appVersion: string,
    timeoutMs = 10000,
  ): Promise<TunHelperHello> {
    if (this.connected) throw new Error('TUN 组件连接已存在')
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.connectOnce(endpoint, token, appVersion, timeoutMs)
      } catch (err) {
        const delay = BUSY_RETRY_DELAYS_MS[attempt]
        if (!(err instanceof TunHelperClientError) || err.code !== 'busy' || delay === undefined) {
          throw err
        }
        await new Promise((resolve) => setTimeout(resolve, delay))
      }
    }
  }

  private async connectOnce(
    endpoint: string,
    token: string,
    appVersion: string,
    timeoutMs: number,
  ): Promise<TunHelperHello> {
    const socket = await this.openSocket(endpoint, timeoutMs)
    this.socket = socket
    this.closed = false
    this.decoder = new FrameDecoder()
    this.attach(socket)
    try {
      const hello = await this.request<TunHelperHello>(
        'hello',
        { protocol_version: TUN_HELPER_PROTOCOL_VERSION, app_version: appVersion, token },
        timeoutMs,
      )
      if (hello?.protocol_version !== TUN_HELPER_PROTOCOL_VERSION) {
        throw new TunHelperClientError(
          'protocol_mismatch',
          `TUN 组件协议不兼容（需要 ${TUN_HELPER_PROTOCOL_VERSION}，收到 ${String(hello?.protocol_version)}）`,
        )
      }
      this.startHeartbeat()
      return hello
    } catch (err) {
      this.close()
      throw err
    }
  }

  private openSocket(endpoint: string, timeoutMs: number): Promise<net.Socket> {
    return new Promise<net.Socket>((resolve, reject) => {
      const socket = net.createConnection({ path: endpoint })
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        socket.destroy()
        reject(new TunHelperClientError('connect_timeout', `连接 TUN 组件超时：${endpoint}`))
      }, timeoutMs)
      socket.once('connect', () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolve(socket)
      })
      socket.once('error', (err) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        reject(new TunHelperClientError('connect_failed', `连接 TUN 组件失败：${err.message}`))
      })
    })
  }

  private attach(socket: net.Socket): void {
    socket.on('data', (chunk: Buffer) => {
      let values: unknown[]
      try {
        values = this.decoder.push(chunk)
      } catch {
        this.emitClose()
        socket.destroy()
        return
      }
      for (const value of values) this.handleValue(value)
    })
    socket.on('error', () => undefined)
    socket.on('close', () => this.emitClose())
  }

  private emitClose(): void {
    if (this.closed) return
    this.closed = true
    this.stopHeartbeat()
    this.socket = null
    for (const p of this.pending.values()) {
      clearTimeout(p.timer)
      p.reject(new TunHelperClientError('helper_closed', 'TUN 组件连接已断开'))
    }
    this.pending.clear()
    this.emit('close')
  }

  private handleValue(value: unknown): void {
    let classified
    try {
      classified = classifyMessage(value)
    } catch {
      return
    }
    if (classified.kind === 'event') {
      this.emit('helper-event', classified.message.event, classified.message.data)
      return
    }
    if (classified.kind !== 'response') return
    const response = classified.message
    const pending = this.pending.get(response.id)
    if (!pending) return
    this.pending.delete(response.id)
    clearTimeout(pending.timer)
    if ('error' in response) {
      pending.reject(new TunHelperClientError(response.error.code, response.error.message))
    } else {
      pending.resolve(response.result)
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat()
    this.heartbeat = setInterval(() => {
      // net-helper handles requests serially and suspends its own lease timer
      // while one is in flight, so a heartbeat sent during apply/restore would
      // only time out and wrongly tear down the session.
      if (this.pending.size > 0) return
      this.request('heartbeat', undefined, 10000).catch(() => this.close())
    }, TUN_HELPER_HEARTBEAT_MS)
    this.heartbeat.unref?.()
  }

  private stopHeartbeat(): void {
    if (this.heartbeat) {
      clearInterval(this.heartbeat)
      this.heartbeat = null
    }
  }

  status(): Promise<TunHelperStatus> {
    return this.request<TunHelperStatus>('status', undefined, 15000)
  }

  apply(config: TunApplyConfig): Promise<TunHelperStatus> {
    // net-helper 的 apply 参数就是配置对象本身。
    return this.request<TunHelperStatus>('apply', config, 65000)
  }

  restore(): Promise<TunHelperStatus> {
    return this.request<TunHelperStatus>('restore', undefined, 65000)
  }

  private request<T>(method: string, params?: unknown, timeoutMs = 15000): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      if (this.closed || !this.socket) {
        reject(new TunHelperClientError('helper_not_running', 'TUN 组件未连接'))
        return
      }
      const id = this.nextID++
      if (this.nextID > Number.MAX_SAFE_INTEGER - 1) this.nextID = 1
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new TunHelperClientError('timeout', `TUN 组件请求 ${method} 超时`))
      }, timeoutMs)
      this.pending.set(id, {
        resolve: resolve as (value: unknown) => void,
        reject,
        timer,
      })
      try {
        this.socket.write(encodeFrame(makeRequest(id, method, params)))
      } catch (err) {
        clearTimeout(timer)
        this.pending.delete(id)
        reject(err instanceof Error ? err : new Error(String(err)))
      }
    })
  }

  close(): void {
    if (this.closed && !this.socket) return
    this.stopHeartbeat()
    const socket = this.socket
    this.closed = true
    this.socket = null
    socket?.destroy()
    for (const p of this.pending.values()) {
      clearTimeout(p.timer)
      p.reject(new TunHelperClientError('helper_closed', 'TUN 组件连接已关闭'))
    }
    this.pending.clear()
  }

  onClose(listener: () => void): () => void {
    this.on('close', listener)
    return () => this.off('close', listener)
  }

  onEvent(listener: (event: string, data: unknown) => void): () => void {
    this.on('helper-event', listener)
    return () => this.off('helper-event', listener)
  }
}
