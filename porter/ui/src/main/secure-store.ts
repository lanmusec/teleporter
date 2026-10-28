import fs from 'node:fs'
import path from 'node:path'
import { safeStorage } from 'electron'

/**
 * The installation identity survives sign-out; the login state does not.
 * Both live in one safeStorage-encrypted file so the private key never leaves
 * the OS secure-storage boundary.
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

export class SecureStore {
  constructor(private readonly file: string) {}

  available(): boolean {
    try {
      return safeStorage.isEncryptionAvailable()
    } catch {
      return false
    }
  }

  load(): StoredIdentity | null {
    if (!this.available()) return null
    try {
      const encrypted = fs.readFileSync(this.file)
      const json = safeStorage.decryptString(encrypted)
      const parsed: unknown = JSON.parse(json)
      if (typeof parsed !== 'object' || parsed === null) return null
      const identity = parsed as StoredIdentity
      if (typeof identity.deviceKey !== 'string' || identity.deviceKey === '') return null
      return identity
    } catch {
      return null
    }
  }

  save(identity: StoredIdentity): void {
    if (!this.available()) {
      throw new Error('系统安全存储不可用（safeStorage），无法保存设备密钥')
    }
    const dir = path.dirname(this.file)
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
    const encrypted = safeStorage.encryptString(JSON.stringify(identity))
    const tmp = this.file + '.tmp'
    fs.writeFileSync(tmp, encrypted, { mode: 0o600 })
    fs.renameSync(tmp, this.file)
  }

  updateCredential(credential: string): void {
    const identity = this.load()
    if (!hasCredential(identity)) return
    identity.credential = credential
    this.save(identity)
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
