import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import dayjs from 'dayjs'
import 'dayjs/locale/zh-cn'
import 'dayjs/locale/zh-tw'
import en from './locales/en'
import zhCN from './locales/zh-CN'
import zhTW from './locales/zh-TW'

export type Language = 'zh-CN' | 'en' | 'zh-TW'

export const LANGUAGES: readonly Language[] = ['zh-CN', 'en', 'zh-TW']
export const LANGUAGE_STORAGE_KEY = 'teleporter.console.lang'

const DAYJS_LOCALE: Record<Language, string> = {
  'zh-CN': 'zh-cn',
  en: 'en',
  'zh-TW': 'zh-tw',
}

export function normalizeLanguage(input?: string | null): Language | null {
  if (!input) return null
  const lower = input.trim().replace(/_/g, '-').toLowerCase()
  if (!lower) return null
  if (
    lower === 'zh-tw' ||
    lower === 'zh-hk' ||
    lower === 'zh-mo' ||
    lower.startsWith('zh-hant')
  ) {
    return 'zh-TW'
  }
  if (lower === 'en' || lower.startsWith('en-')) return 'en'
  if (lower === 'zh' || lower.startsWith('zh-')) return 'zh-CN'
  return null
}

export function resolveLanguage(
  stored?: string | null,
  browserLanguages: readonly string[] = [],
): Language {
  const saved = normalizeLanguage(stored)
  if (saved) return saved
  for (const candidate of browserLanguages) {
    const language = normalizeLanguage(candidate)
    if (language) return language
  }
  return 'en'
}

function storedLanguage(): string | null {
  try {
    if (typeof localStorage === 'undefined') return null
    return localStorage.getItem(LANGUAGE_STORAGE_KEY)
  } catch {
    return null
  }
}

function browserLanguages(): readonly string[] {
  if (typeof navigator === 'undefined') return []
  if (navigator.languages && navigator.languages.length > 0) return navigator.languages
  return navigator.language ? [navigator.language] : []
}

function saveLanguage(language: Language): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(LANGUAGE_STORAGE_KEY, language)
    }
  } catch {
    // Storage unavailable (e.g. private mode): applies to this session only.
  }
}

function applyVisualLanguage(language: Language): void {
  dayjs.locale(DAYJS_LOCALE[language])
  if (typeof document === 'undefined') return
  document.documentElement.lang = language
  document.title = i18n.getFixedT(language)('app.title')
}

export function currentLanguage(): Language {
  return normalizeLanguage(i18n.resolvedLanguage ?? i18n.language) ?? 'en'
}

export async function setLanguage(language: Language): Promise<void> {
  await i18n.changeLanguage(language)
  saveLanguage(language)
  applyVisualLanguage(language)
}

const initialLanguage = resolveLanguage(storedLanguage(), browserLanguages())

void i18n.use(initReactI18next).init({
  resources: {
    'zh-CN': { translation: zhCN },
    en: { translation: en },
    'zh-TW': { translation: zhTW },
  },
  lng: initialLanguage,
  fallbackLng: 'en',
  supportedLngs: LANGUAGES,
  initAsync: false,
  returnNull: false,
  interpolation: { escapeValue: false },
})

i18n.on('languageChanged', (language) => {
  const normalized = normalizeLanguage(language) ?? 'en'
  applyVisualLanguage(normalized)
})

// With initAsync:false, languageChanged fires before the listener is registered, so first-paint side effects must be applied explicitly.
applyVisualLanguage(initialLanguage)

const dynamicT = i18n.t.bind(i18n) as (
  key: string,
  options?: Record<string, string | number>,
) => string

// For non-component modules and error-code mapping (the key depends on the runtime error code).
export function translate(key: string, options?: Record<string, string | number>): string {
  return dynamicT(key, options)
}

export default i18n
