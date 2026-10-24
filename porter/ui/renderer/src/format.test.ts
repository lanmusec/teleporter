import { describe, expect, it } from 'vitest'
import { bytes, remainingUntil, shortID } from './format'

describe('format', () => {
  it('formats byte counts', () => {
    expect(bytes(0)).toBe('0 B')
    expect(bytes(512)).toBe('512 B')
    expect(bytes(1024)).toBe('1.0 KB')
    expect(bytes(1536)).toBe('1.5 KB')
    expect(bytes(10 * 1024 * 1024)).toBe('10 MB')
  })

  it('shortens long identifiers without changing short ones', () => {
    expect(shortID('abc')).toBe('abc')
    const id = '12D3KooWSoQNtMoEWu49Cv3hMeczTk9V1Ydd2eoJDtDmJrKXKUTf'
    const short = shortID(id, 10)
    expect(short.startsWith('12D3KooWSo')).toBe(true)
    expect(short.endsWith('KXKUTf')).toBe(true)
    expect(short.length).toBeLessThan(id.length)
  })

  it('formats credential time remaining', () => {
    const now = Date.UTC(2026, 0, 1, 0, 0, 0)
    const at = (seconds: number) => now / 1000 + seconds
    expect(remainingUntil(undefined, now)).toBe('—')
    expect(remainingUntil(at(-1), now)).toBe('已过期')
    expect(remainingUntil(at(45 * 60), now)).toBe('45m')
    expect(remainingUntil(at((2 * 60 + 12) * 60), now)).toBe('2h 12m')
    expect(remainingUntil(at(2 * 24 * 3600 + 3 * 3600), now)).toBe('2d 3h')
  })
})
