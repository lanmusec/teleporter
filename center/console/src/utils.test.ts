import { describe, expect, it } from 'vitest'
import { fmtTime, isOnline, relTime, shortId } from './utils'

describe('shortId', () => {
  it('truncates long ids', () => {
    expect(shortId('12D3KooWabcdefghijklmn', 6)).toBe('12D3Ko…')
  })
  it('keeps short ids as-is', () => {
    expect(shortId('net-a')).toBe('net-a')
  })
})

describe('relTime', () => {
  it('formats seconds', () => {
    expect(relTime(new Date(Date.now() - 5000).toISOString())).toBe('5 秒前')
  })
  it('formats minutes', () => {
    expect(relTime(new Date(Date.now() - 300000).toISOString())).toBe('5 分钟前')
  })
  it('formats hours', () => {
    expect(relTime(new Date(Date.now() - 3 * 3600_000).toISOString())).toBe('3 小时前')
  })
})

describe('fmtTime', () => {
  it('formats date to minutes', () => {
    expect(fmtTime('2026-10-15T09:12:00Z')).toMatch(/^2026-10-15 \d{2}:\d{2}$/)
  })
})

describe('isOnline', () => {
  it('true within 60s, false beyond', () => {
    expect(isOnline(new Date(Date.now() - 10_000).toISOString())).toBe(true)
    expect(isOnline(new Date(Date.now() - 120_000).toISOString())).toBe(false)
  })
})
