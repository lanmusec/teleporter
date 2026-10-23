import { beforeEach, describe, expect, it } from 'vitest'
import i18n from './i18n'
import { fmtTime, isOnline, relTime, shortId } from './utils'

beforeEach(async () => {
  await i18n.changeLanguage('zh-CN')
})

describe('shortId', () => {
  it('truncates long ids', () => {
    expect(shortId('12D3KooWabcdefghijklmn', 6)).toBe('12D3Ko…')
  })
  it('keeps short ids as-is', () => {
    expect(shortId('net-a')).toBe('net-a')
  })
})

describe('relTime', () => {
  it('formats relative time in simplified Chinese', () => {
    expect(relTime(new Date(Date.now() - 5000).toISOString())).toBe('5 秒前')
    expect(relTime(new Date(Date.now() - 300000).toISOString())).toBe('5 分钟前')
    expect(relTime(new Date(Date.now() - 3 * 3600_000).toISOString())).toBe('3 小时前')
  })

  it('formats relative time in English with plurals', async () => {
    await i18n.changeLanguage('en')
    expect(relTime(new Date(Date.now() - 1000).toISOString())).toBe('1 second ago')
    expect(relTime(new Date(Date.now() - 5000).toISOString())).toBe('5 seconds ago')
    expect(relTime(new Date(Date.now() - 300000).toISOString())).toBe('5 minutes ago')
    expect(relTime(new Date(Date.now() - 3 * 3600_000).toISOString())).toBe('3 hours ago')
  })

  it('formats relative time in traditional Chinese', async () => {
    await i18n.changeLanguage('zh-TW')
    expect(relTime(new Date(Date.now() - 5000).toISOString())).toBe('5 秒前')
    expect(relTime(new Date(Date.now() - 300000).toISOString())).toBe('5 分鐘前')
    expect(relTime(new Date(Date.now() - 3 * 3600_000).toISOString())).toBe('3 小時前')
  })
})

describe('fmtTime', () => {
  it('keeps the numeric format for simplified Chinese', () => {
    expect(fmtTime('2026-10-15T09:12:00Z')).toMatch(/^2026-10-15 \d{2}:\d{2}$/)
  })

  it('uses locale formatting for other languages', async () => {
    await i18n.changeLanguage('en')
    expect(fmtTime('2026-10-15T09:12:00Z')).toMatch(/\d{2}:\d{2}/)
    await i18n.changeLanguage('zh-TW')
    expect(fmtTime('2026-10-15T09:12:00Z')).toContain('2026')
  })
})

describe('isOnline', () => {
  it('true within 60s, false beyond', () => {
    expect(isOnline(new Date(Date.now() - 10_000).toISOString())).toBe(true)
    expect(isOnline(new Date(Date.now() - 120_000).toISOString())).toBe(false)
  })
})
