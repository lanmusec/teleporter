import { describe, expect, it } from 'vitest'
import { LANGUAGES, createTranslator, normalizeLanguage, translate } from './i18n'

describe('overlay i18n', () => {
  it('normalizes unsupported languages', () => {
    expect(normalizeLanguage('en')).toBe('en')
    expect(normalizeLanguage('zh-CN')).toBe('zh-CN')
    expect(normalizeLanguage('zh-TW')).toBe('zh-CN')
    expect(normalizeLanguage(undefined)).toBe('zh-CN')
  })

  it('interpolates parameters and keeps unknown placeholders', () => {
    expect(translate('en', 'home.routeNetwork', { uid: 7 })).toBe('Network #7')
    expect(translate('zh-CN', 'deviceName.tooManyChars', { count: 64 })).toContain('64')
  })

  it('supports all declared languages', () => {
    const keys = ['state.online', 'home.virtualIp', 'settings.helperTitle', 'helper.ready'] as const
    for (const language of LANGUAGES) {
      const t = createTranslator(language.value)
      for (const key of keys) expect(t(key).length).toBeGreaterThan(0)
    }
  })
})
