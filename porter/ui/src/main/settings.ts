import fs from 'node:fs'
import path from 'node:path'
import { DEFAULT_SETTINGS } from '../shared/defaults'
import { normalizeLanguage } from '../shared/i18n'
import { normalizeTrafficMode, normalizeTunDnsSuffixes } from '../shared/tun'
import type { AppSettings } from '../shared/types'

export class SettingsStore {
  constructor(private readonly file: string) {}

  load(): AppSettings {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8')) as Partial<AppSettings>
      const merged = { ...DEFAULT_SETTINGS, ...raw, language: normalizeLanguage(raw.language) }
      return {
        ...merged,
        trafficMode: normalizeTrafficMode(merged.trafficMode),
        tunDnsFallback: typeof merged.tunDnsFallback === 'boolean' ? merged.tunDnsFallback : DEFAULT_SETTINGS.tunDnsFallback,
        tunDnsSuffixes: normalizeTunDnsSuffixes(merged.tunDnsSuffixes),
      }
    } catch {
      return { ...DEFAULT_SETTINGS }
    }
  }

  save(settings: AppSettings): void {
    const dir = path.dirname(this.file)
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    const tmp = this.file + '.tmp'
    fs.writeFileSync(tmp, JSON.stringify(settings, null, 2), { mode: 0o600 })
    fs.renameSync(tmp, this.file)
  }
}
