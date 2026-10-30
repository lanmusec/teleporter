import fs from 'node:fs'
import path from 'node:path'
import { DEFAULT_SETTINGS } from '../shared/defaults'
import { normalizeLanguage } from '../shared/i18n'
import type { AppSettings } from '../shared/types'

export class SettingsStore {
  constructor(private readonly file: string) {}

  load(): AppSettings {
    try {
      const raw = JSON.parse(fs.readFileSync(this.file, 'utf8')) as Partial<AppSettings>
      return {
        language: normalizeLanguage(raw.language),
        center: typeof raw.center === 'string' ? raw.center : DEFAULT_SETTINGS.center,
        deviceName: typeof raw.deviceName === 'string' ? raw.deviceName : DEFAULT_SETTINGS.deviceName,
        autoStart: raw.autoStart === true,
        closeToTray: raw.closeToTray !== false,
        relayOnly: raw.relayOnly === true,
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
