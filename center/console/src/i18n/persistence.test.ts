import { afterEach, describe, expect, it, vi } from 'vitest'

function memoryStorage(initial: Record<string, string> = {}) {
  const map = new Map(Object.entries(initial))
  return {
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, value)
    },
    removeItem: (key: string) => {
      map.delete(key)
    },
    clear: () => map.clear(),
    key: (index: number) => [...map.keys()][index] ?? null,
    get length() {
      return map.size
    },
    map,
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
  vi.resetModules()
})

describe('language persistence', () => {
  it('uses the stored preference on startup and persists changes', async () => {
    const storage = memoryStorage({ 'teleporter.console.lang': 'zh-TW' })
    vi.stubGlobal('localStorage', storage)
    vi.resetModules()
    const mod = await import('./index')
    expect(mod.currentLanguage()).toBe('zh-TW')

    await mod.setLanguage('en')
    expect(storage.map.get('teleporter.console.lang')).toBe('en')
    expect(mod.currentLanguage()).toBe('en')
  })

  it('ignores an unsupported stored language', async () => {
    const storage = memoryStorage({ 'teleporter.console.lang': 'de-DE' })
    vi.stubGlobal('localStorage', storage)
    vi.resetModules()
    const mod = await import('./index')
    expect(mod.currentLanguage()).toBe('en')
  })
})
