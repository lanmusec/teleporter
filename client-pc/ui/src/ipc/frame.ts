import { Buffer } from 'node:buffer'

/** 单帧上限，与 Go 侧 rpc.MaxFrameSize 一致。 */
export const MAX_FRAME_SIZE = 1 << 20

export type FrameErrorCode = 'frame_too_large' | 'invalid_frame'

export class FrameError extends Error {
  constructor(
    readonly code: FrameErrorCode,
    message: string,
  ) {
    super(message)
    this.name = 'FrameError'
  }
}

/** 编码一帧：4 字节大端长度 + JSON body。 */
export function encodeFrame(value: unknown): Buffer {
  let json: string | undefined
  try {
    json = JSON.stringify(value)
  } catch (err) {
    throw new FrameError('invalid_frame', `value is not JSON serializable: ${String(err)}`)
  }
  if (json === undefined) {
    throw new FrameError('invalid_frame', 'value is not JSON serializable')
  }
  const body = Buffer.from(json, 'utf8')
  if (body.length === 0) {
    throw new FrameError('invalid_frame', 'empty frame')
  }
  if (body.length > MAX_FRAME_SIZE) {
    throw new FrameError('frame_too_large', `frame ${body.length} exceeds ${MAX_FRAME_SIZE}`)
  }
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(body.length, 0)
  return Buffer.concat([header, body])
}

/**
 * 增量解码器：push 任意切分的字节块，返回本轮完整帧。
 * 顺序与写入顺序一致；超大帧或非法 JSON 立即抛 FrameError。
 */
export class FrameDecoder {
  private buffer: Buffer = Buffer.alloc(0)
  private expected: number | undefined

  push(chunk: Buffer): unknown[] {
    if (chunk.length > 0) {
      this.buffer = Buffer.concat([this.buffer, chunk])
    }
    const frames: unknown[] = []
    for (;;) {
      if (this.expected === undefined) {
        if (this.buffer.length < 4) break
        const length = this.buffer.readUInt32BE(0)
        this.buffer = this.buffer.subarray(4)
        if (length === 0) {
          throw new FrameError('invalid_frame', 'empty frame')
        }
        if (length > MAX_FRAME_SIZE) {
          throw new FrameError('frame_too_large', `frame ${length} exceeds ${MAX_FRAME_SIZE}`)
        }
        this.expected = length
      }
      if (this.buffer.length < this.expected) break
      const body = this.buffer.subarray(0, this.expected)
      this.buffer = this.buffer.subarray(this.expected)
      this.expected = undefined
      let value: unknown
      try {
        value = JSON.parse(body.toString('utf8'))
      } catch (err) {
        throw new FrameError('invalid_frame', `invalid JSON: ${String(err)}`)
      }
      frames.push(value)
    }
    return frames
  }
}
