import net from 'node:net'
import { EventEmitter } from 'node:events'
import { FrameDecoder, encodeFrame } from '../ipc/frame'
import { classifyMessage, makeRequest } from '../ipc/protocol'
import type { EngineEvent } from '../shared/types'

interface Pending {
  resolve: (value: unknown) => void
  reject: (err: Error) => void
  timer: NodeJS.Timeout
}

export class EngineRPCError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message)
    this.name = 'EngineRPCError'
  }
}

export class EngineRPC extends EventEmitter {
  private socket: net.Socket | null = null
  private decoder = new FrameDecoder()
  private pending = new Map<number, Pending>()
  private nextID = 1
  private closed = true

  constructor(private readonly endpoint: string) {
    super()
  }

  get connected(): boolean {
    return !this.closed && this.socket !== null
  }

  async connect(timeoutMs = 8000): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const socket = net.createConnection({ path: this.endpoint })
      let settled = false
      const timer = setTimeout(() => {
        if (settled) return
        settled = true
        socket.destroy()
        reject(new Error('engine control connect timeout'))
      }, timeoutMs)
      socket.once('connect', () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        this.socket = socket
        this.closed = false
        this.attach(socket)
        resolve()
      })
      socket.once('error', (err) => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        reject(err)
      })
    })
  }

  private attach(socket: net.Socket): void {
    socket.on('data', (chunk: Buffer) => {
      let values: unknown[]
      try {
        values = this.decoder.push(chunk)
      } catch (err) {
        this.emit('error', err)
        socket.destroy()
        return
      }
      for (const value of values) {
        this.handleValue(value)
      }
    })
    socket.on('error', (err) => this.emit('error', err))
    socket.on('close', () => {
      this.closed = true
      this.socket = null
      for (const [id, p] of this.pending) {
        clearTimeout(p.timer)
        p.reject(new EngineRPCError('engine_closed', `engine control closed (request ${id})`))
      }
      this.pending.clear()
      this.emit('close')
    })
  }

  private handleValue(value: unknown): void {
    const classified = classifyMessage(value)
    if (classified.kind === 'event') {
      this.emit('event', { event: classified.message.event, data: classified.message.data } as EngineEvent)
      return
    }
    if (classified.kind !== 'response') return
    const response = classified.message
    const pending = this.pending.get(response.id)
    if (!pending) return
    this.pending.delete(response.id)
    clearTimeout(pending.timer)
    if ('error' in response) {
      pending.reject(new EngineRPCError(response.error.code, response.error.message))
    } else {
      pending.resolve(response.result)
    }
  }

  request<T>(method: string, params?: unknown, timeoutMs = 60000): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      if (this.closed || !this.socket) {
        reject(new EngineRPCError('engine_not_running', 'engine is not connected'))
        return
      }
      const id = this.nextID++
      if (this.nextID > Number.MAX_SAFE_INTEGER - 1) this.nextID = 1
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new EngineRPCError('timeout', `engine request ${method} timed out`))
      }, timeoutMs)
      this.pending.set(id, { resolve: resolve as (value: unknown) => void, reject, timer })
      try {
        this.socket.write(encodeFrame(makeRequest(id, method, params)))
      } catch (err) {
        clearTimeout(timer)
        this.pending.delete(id)
        reject(err as Error)
      }
    })
  }

  close(): void {
    this.closed = true
    this.socket?.destroy()
    this.socket = null
  }
}
