import { describe, expect, it } from 'vitest'
import {
  DEFAULT_LANGUAGE,
  LANGUAGES,
  createTranslator,
  normalizeLanguage,
  translate,
} from './i18n'

describe('i18n', () => {
  it('normalizes unsupported languages to the default', () => {
    expect(normalizeLanguage('zh-CN')).toBe('zh-CN')
    expect(normalizeLanguage('en')).toBe('en')
    expect(normalizeLanguage('zh-TW')).toBe('zh-TW')
    expect(normalizeLanguage('fr')).toBe(DEFAULT_LANGUAGE)
    expect(normalizeLanguage(undefined)).toBe(DEFAULT_LANGUAGE)
  })

  it('offers Simplified Chinese, English and Traditional Chinese', () => {
    expect(LANGUAGES.map((item) => item.value)).toEqual(['zh-CN', 'en', 'zh-TW'])
  })

  it('interpolates named parameters and leaves unknown placeholders intact', () => {
    expect(translate('en', 'common.copy')).toBe('Copy')
    expect(translate('en', 'deviceName.tooManyChars', { count: 32 })).toContain('32')
    expect(translate('en', 'proxy.msg.helperUnavailable', { detail: 'EPIPE' })).toBe(
      'System proxy helper unavailable: EPIPE',
    )
    expect(translate('en', 'proxy.msg.helperUnavailable')).toBe(
      'System proxy helper unavailable: {detail}',
    )
  })

  it('creates a translator bound to a normalized language', () => {
    expect(createTranslator('zh-TW')('state.online')).toBe('已連線')
    expect(createTranslator('unknown')('state.online')).toBe('已连接')
  })
})
