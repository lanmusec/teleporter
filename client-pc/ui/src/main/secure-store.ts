import fs from 'node:fs'
import path from 'node:path'
import { safeStorage } from 'electron'

export interface StoredIdentity {
  center: string
  deviceName: string
  deviceKey: string
  credential: string
  centerPublicKey: string
  deviceId?: number
  peerId?: string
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
      const identity = JSON.parse(json) as StoredIdentity
      if (!identity.center || !identity.deviceKey || !identity.credential) return null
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
    if (!identity) return
    identity.credential = credential
    this.save(identity)
  }

  clear(): void {
    try {
      fs.unlinkSync(this.file)
    } catch {
      // already absent
    }
  }
}
