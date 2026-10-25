import fs from 'node:fs'
import path from 'node:path'

const MAX_BYTES = 2 * 1024 * 1024

/**
 * Small append-only main-process log for postmortem diagnostics. The renderer
 * Logs page remains in-memory; this file survives restarts and captures app,
 * engine and helper startup failures that otherwise only reach /dev/null for
 * GUI launches.
 *
 * Never write credentials, device keys or helper tokens here.
 */
export class FileLog {
  private readonly file: string
  private readonly previous: string

  constructor(dir: string) {
    this.file = path.join(dir, 'app.log')
    this.previous = `${this.file}.1`
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
      const info = fs.statSync(this.file, { throwIfNoEntry: false })
      if (info && info.size > MAX_BYTES) {
        try {
          fs.rmSync(this.previous, { force: true })
          fs.renameSync(this.file, this.previous)
        } catch {
          // keep appending if rotation is not possible
        }
      }
    } catch {
      // diagnostics must never break startup
    }
  }

  write(level: string, message: string, at = Date.now()): void {
    const line = `${new Date(at).toISOString()} ${level} ${message}\n`
    try {
      fs.appendFileSync(this.file, line, { mode: 0o600 })
    } catch {
      // diagnostics must never break startup
    }
  }
}
