import fs from 'node:fs'
import path from 'node:path'
import { safeStorage } from 'electron'

/**
 * The installation identity survives sign-out; session credentials do not.
 * Only installation-level fields are written to disk. Session credentials are
 * memory-only, so every application launch requires signing in again.
 */
export interface StoredIdentity {
  deviceKey: string
  peerId?: string
  deviceName: string

  center?: string
  centerPublicKey?: string
  credential?: string
  deviceId?: number
}

export type LinkedIdentity = StoredIdentity & {
  center: string
  credential: string
}

export function hasCredential(identity: StoredIdentity | null): identity is LinkedIdentity {
  return identity !== null && Boolean(identity.center && identity.credential)
}

/** Strips session fields so only installation-level data is persisted or retained. */
export function installationIdentity(identity: StoredIdentity): StoredIdentity {
  const retained: StoredIdentity = {
    deviceKey: identity.deviceKey,
    deviceName: identity.deviceName,
  }
  if (identity.peerId) retained.peerId = identity.peerId
  return retained
}

export class SecureStore {
  constructor(private readonly file: string) {}

  async available(): Promise<boolean> {
    try {
      return await safeStorage.isAsyncEncryptionAvailable()
    } catch {
      return false
    }
  }

  /**
   * Linux without a desktop keyring falls back to Chromium's basic_text store,
   * which uses a hardcoded key and only protects the file via permissions.
   */
  isDegraded(): boolean {
    return this.backend() === 'basic_text'
  }

  backend(): string {
    if (process.platform !== 'linux') return 'os'
    try {
      return safeStorage.getSelectedStorageBackend()
    } catch {
      return 'unknown'
    }
  }

  async load(): Promise<StoredIdentity | null> {
    if (!(await this.available())) return null
    try {
      const encrypted = fs.readFileSync(this.file)
      const { result, shouldReEncrypt } = await safeStorage.decryptStringAsync(encrypted)
      const parsed: unknown = JSON.parse(result)
      if (typeof parsed !== 'object' || parsed === null) return null
      const identity = parsed as StoredIdentity
      if (typeof identity.deviceKey !== 'string' || identity.deviceKey === '') return null
      if (shouldReEncrypt) await this.save(identity).catch(() => undefined)
      return identity
    } catch {
      return null
    }
  }

  async save(identity: StoredIdentity): Promise<void> {
    if (!(await this.available())) {
      throw new Error('system secure storage (safeStorage) is unavailable; cannot save the device key')
    }
    const dir = path.dirname(this.file)
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    const encrypted = await safeStorage.encryptStringAsync(JSON.stringify(installationIdentity(identity)))
    const tmp = this.file + '.tmp'
    fs.writeFileSync(tmp, encrypted, { mode: 0o600 })
    fs.renameSync(tmp, this.file)
  }

  /**
   * Deletes the identity file. This is destructive and must not be used for
   * sign-out: it permanently discards the installation key and PeerID.
   */
  clear(): void {
    try {
      fs.unlinkSync(this.file)
    } catch {
      // already absent
    }
  }
}
