import { describe, expect, it } from 'vitest'
import i18n, {
  currentLanguage,
  normalizeLanguage,
  resolveLanguage,
  setLanguage,
} from './index'
import en from './locales/en'
import zhCN from './locales/zh-CN'
import zhTW from './locales/zh-TW'

function flatten(value: unknown, prefix = ''): string[] {
  if (typeof value === 'string') return [prefix]
  if (value && typeof value === 'object') {
    return Object.entries(value).flatMap(([key, child]) =>
      flatten(child, prefix ? `${prefix}.${key}` : key),
    )
  }
  return []
}

function keySet(value: unknown): Set<string> {
  return new Set(
    flatten(value).map((key) => key.replace(/_(zero|one|two|few|many|other)$/, '')),
  )
}

describe('normalizeLanguage', () => {
  it.each([
    ['zh-CN', 'zh-CN'],
    ['zh-Hans-CN', 'zh-CN'],
    ['zh', 'zh-CN'],
    ['zh_SG', 'zh-CN'],
    ['zh-TW', 'zh-TW'],
    ['zh-HK', 'zh-TW'],
    ['zh-Hant-TW', 'zh-TW'],
    ['en-US', 'en'],
    ['EN', 'en'],
    ['fr-FR', null],
    ['', null],
    [null, null],
  ])('normalizes %s to %s', (input, expected) => {
    expect(normalizeLanguage(input)).toBe(expected)
  })
})

describe('resolveLanguage', () => {
  it('prefers a stored preference over the browser', () => {
    expect(resolveLanguage('zh-TW', ['en-US'])).toBe('zh-TW')
  })

  it('follows browser language order', () => {
    expect(resolveLanguage(null, ['fr-FR', 'zh-HK'])).toBe('zh-TW')
    expect(resolveLanguage(null, ['zh-Hans-CN'])).toBe('zh-CN')
    expect(resolveLanguage(null, ['en-GB'])).toBe('en')
  })

  it('ignores unknown languages and falls back to English', () => {
    expect(resolveLanguage('de-DE', ['fr-FR'])).toBe('en')
    expect(resolveLanguage(null, [])).toBe('en')
  })
})

describe('translations', () => {
  it('interpolates values', async () => {
    await i18n.changeLanguage('zh-CN')
    expect(
      i18n.t('overview.summary', { networks: 1, gateways: 2, relays: 3 }),
    ).toBe('1 个组网 · 2 个网关 · 3 个中继')
    await i18n.changeLanguage('en')
    expect(
      i18n.t('overview.summary', { networks: 1, gateways: 2, relays: 3 }),
    ).toBe('Networks 1 · Gateways 2 · Relays 3')
  })

  it('handles English plurals', async () => {
    await i18n.changeLanguage('en')
    expect(i18n.t('time.secondsAgo', { count: 1 })).toBe('1 second ago')
    expect(i18n.t('time.secondsAgo', { count: 5 })).toBe('5 seconds ago')
    expect(i18n.t('audit.perPage', { count: 1 })).toBe('1 row/page')
    expect(i18n.t('audit.perPage', { count: 50 })).toBe('50 rows/page')
    await i18n.changeLanguage('zh-CN')
    expect(i18n.t('time.secondsAgo', { count: 5 })).toBe('5 秒前')
  })

  it('switches languages without browser APIs', async () => {
    await setLanguage('zh-TW')
    expect(currentLanguage()).toBe('zh-TW')
    expect(i18n.t('nav.overview')).toBe('總覽')
    await setLanguage('en')
    expect(i18n.t('nav.overview')).toBe('Overview')
  })
})

describe('locale completeness', () => {
  it('keeps en and zh-TW in sync with the canonical zh-CN keys', () => {
    const canonical = [...keySet(zhCN)].sort()
    expect([...keySet(en)].sort()).toEqual(canonical)
    expect([...keySet(zhTW)].sort()).toEqual(canonical)
  })
})
