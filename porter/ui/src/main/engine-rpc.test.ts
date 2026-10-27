import { afterEach, describe, expect, it } from 'vitest'
import net from 'node:net'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { EngineRPC, EngineRPCError } from './engine-rpc'
import { FrameDecoder, encodeFrame } from '../ipc/frame'
import { classifyMessage } from '../ipc/protocol'

const cleanup: (() => void)[] = []

afterEach(() => {
  for (const fn of cleanup.splice(0)) fn()
})

function socketPath(): string {
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\tp-rpc-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`
  }
  return path.join(os.tmpdir(), `tp-rpc-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.sock`)
}

async function startServer(onRequest: (socket: net.Socket, id: number, method: string) => void): Promise<string> {
  const endpoint = socketPath()
  const server = net.createServer((socket) => {
    const decoder = new FrameDecoder()
    socket.on('data', (chunk) => {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk
      for (const value of decoder.push(buf)) {
        const msg = classifyMessage(value)
        if (msg.kind === 'request') onRequest(socket, msg.message.id, msg.message.method)
      }
    })
  })
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(endpoint, resolve)
  })
  cleanup.push(() => {
    server.close()
    if (process.platform !== 'win32') {
      try {
        fs.unlinkSync(endpoint)
      } catch {
        // absent
      }
    }
  })
  return endpoint
}

describe('EngineRPC', () => {
  it('handles responses and preserves event order', async () => {
    const endpoint = await startServer((socket, id, method) => {
      if (method !== 'hello') return
      socket.write(encodeFrame({ event: 'status.changed', data: { state: 'online' } }))
      socket.write(encodeFrame({ id, result: { ok: true } }))
    })
    const rpc = new EngineRPC(endpoint)
    cleanup.push(() => rpc.close())
    const events: string[] = []
    rpc.on('event', (event) => events.push(event.event))
    await rpc.connect()
    const result = await rpc.request<{ ok: boolean }>('hello', { protocol_version: '1.1' })
    expect(result).toEqual({ ok: true })
    expect(events).toEqual(['status.changed'])
  })

  it('rejects engine error responses with their code', async () => {
    const endpoint = await startServer((socket, id) => {
      socket.write(encodeFrame({ id, error: { code: 'device_revoked', message: 'revoked' } }))
    })
    const rpc = new EngineRPC(endpoint)
    cleanup.push(() => rpc.close())
    await rpc.connect()
    await expect(rpc.request('unlock')).rejects.toMatchObject({ code: 'device_revoked' })
  })

  it('times out requests', async () => {
    const endpoint = await startServer(() => undefined)
    const rpc = new EngineRPC(endpoint)
    cleanup.push(() => rpc.close())
    await rpc.connect()
    await expect(rpc.request('slow', undefined, 40)).rejects.toBeInstanceOf(EngineRPCError)
  })

  it('rejects pending requests when the connection closes', async () => {
    const holder: { socket: net.Socket | null } = { socket: null }
    const endpoint = await startServer((socket) => {
      holder.socket = socket
    })
    const rpc = new EngineRPC(endpoint)
    cleanup.push(() => rpc.close())
    await rpc.connect()
    const pending = rpc.request('wait', undefined, 5000)
    await new Promise((resolve) => setTimeout(resolve, 50))
    holder.socket?.destroy()
    await expect(pending).rejects.toMatchObject({ code: 'engine_closed' })
  })
})
