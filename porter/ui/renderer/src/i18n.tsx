import { createContext, useContext, useMemo, type ReactNode } from 'react'
import {
  DEFAULT_LANGUAGE,
  createTranslator,
  normalizeLanguage,
  type Language,
  type Translator,
} from '../../src/shared/i18n'

interface I18nValue {
  language: Language
  t: Translator
}

const fallback: I18nValue = {
  language: DEFAULT_LANGUAGE,
  t: createTranslator(DEFAULT_LANGUAGE),
}

const I18nContext = createContext<I18nValue>(fallback)

export function I18nProvider({ language, children }: { language: unknown; children: ReactNode }) {
  const value = useMemo<I18nValue>(() => {
    const normalized = normalizeLanguage(language)
    return { language: normalized, t: createTranslator(normalized) }
  }, [language])
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nValue {
  return useContext(I18nContext)
}
