import { Buffer } from 'node:buffer'
import { describe, expect, it } from 'vitest'
import { FrameDecoder, FrameError, MAX_FRAME_SIZE, encodeFrame } from './frame'

function frameOf(json: string): Buffer {
  const body = Buffer.from(json, 'utf8')
  const header = Buffer.alloc(4)
  header.writeUInt32BE(body.length, 0)
  return Buffer.concat([header, body])
}

function expectFrameError(fn: () => void, code: FrameError['code']): void {
  try {
    fn()
  } catch (err) {
    expect(err).toBeInstanceOf(FrameError)
    expect((err as FrameError).code).toBe(code)
    return
  }
  throw new Error('expected FrameError')
}

describe('encodeFrame', () => {
  it('roundtrips through the decoder', () => {
    const decoder = new FrameDecoder()
    expect(decoder.push(encodeFrame({ hello: 'world', n: 1 }))).toEqual([{ hello: 'world', n: 1 }])
  })

  it('rejects oversized bodies', () => {
    expectFrameError(() => encodeFrame({ blob: 'x'.repeat(MAX_FRAME_SIZE) }), 'frame_too_large')
  })

  it('rejects values JSON cannot represent', () => {
    expectFrameError(() => encodeFrame(undefined), 'invalid_frame')
    const circular: Record<string, unknown> = {}
    circular.self = circular
    expectFrameError(() => encodeFrame(circular), 'invalid_frame')
  })
})

describe('FrameDecoder', () => {
  it('returns multiple frames from one chunk in order', () => {
    const decoder = new FrameDecoder()
    expect(decoder.push(Buffer.concat([encodeFrame({ i: 1 }), encodeFrame({ i: 2 })]))).toEqual([
      { i: 1 },
      { i: 2 },
    ])
  })

  it('handles byte-by-byte delivery', () => {
    const frame = encodeFrame({ event: 'status.changed', data: { state: 'connected' } })
    const decoder = new FrameDecoder()
    const out: unknown[] = []
    for (const byte of frame) {
      out.push(...decoder.push(Buffer.from([byte])))
    }
    expect(out).toEqual([{ event: 'status.changed', data: { state: 'connected' } }])
  })

  it('holds a partial body until complete', () => {
    const frame = frameOf('{"i":1}')
    const decoder = new FrameDecoder()
    expect(decoder.push(frame.subarray(0, frame.length - 2))).toEqual([])
    expect(decoder.push(frame.subarray(frame.length - 2))).toEqual([{ i: 1 }])
  })

  it('rejects an oversized declared length before buffering the body', () => {
    const header = Buffer.alloc(4)
    header.writeUInt32BE(MAX_FRAME_SIZE + 1, 0)
    expectFrameError(() => new FrameDecoder().push(header), 'frame_too_large')
  })

  it('rejects empty frames', () => {
    expectFrameError(() => new FrameDecoder().push(Buffer.alloc(4)), 'invalid_frame')
  })

  it('rejects invalid JSON', () => {
    expectFrameError(() => new FrameDecoder().push(frameOf('not-json')), 'invalid_frame')
  })

  it('preserves event order across irregular chunks', () => {
    const n = 100
    const frames = Array.from({ length: n }, (_, i) => encodeFrame({ event: 'traffic', data: { i } }))
    const all = Buffer.concat(frames)
    const decoder = new FrameDecoder()
    const out: Array<{ event: string; data: { i: number } }> = []
    const sizes = [1, 2, 3, 5, 7]
    let offset = 0
    let k = 0
    while (offset < all.length) {
      const size = sizes[k++ % sizes.length]
      out.push(...(decoder.push(all.subarray(offset, offset + size)) as typeof out))
      offset += size
    }
    expect(out.map((v) => v.data.i)).toEqual(Array.from({ length: n }, (_, i) => i))
  })

  it('ignores empty chunks', () => {
    expect(new FrameDecoder().push(Buffer.alloc(0))).toEqual([])
  })
})
