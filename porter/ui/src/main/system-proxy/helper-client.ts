import { EventEmitter } from 'node:events'
import net from 'node:net'
import { FrameDecoder, encodeFrame } from '../../ipc/frame'
import { classifyMessage, makeRequest } from '../../ipc/protocol'

/** helper 协议版本必须与 Go 侧 helperProtocolVersion 一致。 */
export const HELPER_PROTOCOL_VERSION = '1'
export const HELPER_HEARTBEAT_MS = 5000

export interface HelperTarget {
  http_addr: string
  socks_addr: string
}

export type HelperState = 'disabled' | 'applying' | 'active' | 'conflict'

export interface HelperStatus {
  version: string
  protocol_version: string
  platform: string
  state: HelperState
  target?: HelperTarget
  message?: string
  conflicts?: string[]
}

export interface HelperHello {
  protocol_version: string
  version: string
  platform: string
  uid: number
}

export class HelperClientError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message)
    this.name = 'HelperClientError'
  }
}

export interface HelperClientLike {
  connect(endpoint: string, token: string, appVersion: string): Promise<HelperHello>
  apply(target: HelperTarget): Promise<HelperStatus>
  restore(): Promise<HelperStatus>
  status(): Promise<HelperStatus>
  close(): void
  onClose(listener: () => void): () => void
  onEvent(listener: (event: string, data: unknown) => void): () => void
}

interface Pending {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
  timer: NodeJS.Timeout
}

/** probe 关闭连接与下一次 hello 之间存在短暂的服务端会话释放窗口。 */
const BUSY_RETRY_DELAYS_MS = [50, 100, 150, 200, 250]

/** 与 tporter-helper 之间的 JSON-RPC 客户端；发起心跳并感知断连。 */
export class HelperClient extends EventEmitter implements HelperClientLike {
  private socket: net.Socket | null = null
  private decoder = new FrameDecoder()
  private pending = new Map<number, Pending>()
  private nextID = 1
  private heartbeat: NodeJS.Timeout | null = null
  private closed = true

  get connected(): boolean {
    return !this.closed && this.socket !== null
  }

  async connect(endpoint: string, token: string, appVersion: string, timeoutMs = 10000): Promise<HelperHello> {
    if (this.connected) throw new Error('系统代理组件连接已存在')
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.connectOnce(endpoint, token, appVersion, timeoutMs)
      } catch (err) {
        const delay = BUSY_RETRY_DELAYS_MS[attempt]
        if (!(err instanceof HelperClientError) || err.code !== 'busy' || delay === undefined) throw err
        await new Promise((resolve) => setTimeout(resolve, delay))
      }
    }
  }

  private async connectOnce(
    endpoint: string,
    token: string,
    appVersion: string,
    timeoutMs: number,
  ): Promise<HelperHello> {
    const socket = await this.openSocket(endpoint, timeoutMs)
    this.socket = socket
    this.closed = false
    this.decoder = new FrameDecoder()
    this.attach(socket)
    try {
      const hello = await this.request<HelperHello>(
        'hello',
        { protocol_version: HELPER_PROTOCOL_VERSION, app_version: appVersion, token },
        timeoutMs,
      )
      if (hello?.protocol_version !== HELPER_PROTOCOL_VERSION) {
        throw new HelperClientError(
          'version_mismatch',
          `系统代理组件协议不兼容（需要 ${HELPER_PROTOCOL_VERSION}，收到 ${String(hello?.protocol_version)}）`,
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
        reject(new HelperClientError('connect_timeout', `连接系统代理组件超时：${endpoint}`))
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
        reject(new HelperClientError('connect_failed', `连接系统代理组件失败：${err.message}`))
      })
    })
  }

  private attach(socket: net.Socket): void {
    socket.on('data', (chunk: Buffer) => {
      let values: unknown[]
      try {
        values = this.decoder.push(chunk)
      } catch (err) {
        this.emitClose()
        socket.destroy()
        return
      }
      for (const value of values) this.handleValue(value)
    })
    // socket 错误统一由 close 处理，避免 EventEmitter 的 error 事件直接抛出。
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
      p.reject(new HelperClientError('helper_closed', '系统代理组件连接已断开'))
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
      pending.reject(new HelperClientError(response.error.code, response.error.message))
    } else {
      pending.resolve(response.result)
    }
  }

  private startHeartbeat(): void {
    this.stopHeartbeat()
    this.heartbeat = setInterval(() => {
      this.request('heartbeat', undefined, 10000).catch(() => this.close())
    }, HELPER_HEARTBEAT_MS)
    this.heartbeat.unref?.()
  }

  private stopHeartbeat(): void {
    if (this.heartbeat) {
      clearInterval(this.heartbeat)
      this.heartbeat = null
    }
  }

  status(): Promise<HelperStatus> {
    return this.request<HelperStatus>('status', undefined, 15000)
  }

  apply(target: HelperTarget): Promise<HelperStatus> {
    return this.request<HelperStatus>('apply', { target }, 65000)
  }

  restore(): Promise<HelperStatus> {
    return this.request<HelperStatus>('restore', undefined, 65000)
  }

  private request<T>(method: string, params?: unknown, timeoutMs = 15000): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      if (this.closed || !this.socket) {
        reject(new HelperClientError('helper_not_running', '系统代理组件未连接'))
        return
      }
      const id = this.nextID++
      if (this.nextID > Number.MAX_SAFE_INTEGER - 1) this.nextID = 1
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new HelperClientError('timeout', `系统代理组件请求 ${method} 超时`))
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
    // socket 的 close 事件此时会提前返回，手动清理挂起请求。
    for (const p of this.pending.values()) {
      clearTimeout(p.timer)
      p.reject(new HelperClientError('helper_closed', '系统代理组件连接已关闭'))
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
