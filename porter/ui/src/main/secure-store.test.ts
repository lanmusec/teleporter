import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const electronState = vi.hoisted(() => ({ available: true }))

vi.mock('electron', () => ({
  safeStorage: {
    isAsyncEncryptionAvailable: async () => electronState.available,
    encryptStringAsync: async (value: string) => Buffer.from(value, 'utf8'),
    decryptStringAsync: async (value: Buffer) => ({
      result: value.toString('utf8'),
      shouldReEncrypt: false,
    }),
    getSelectedStorageBackend: () => 'gnome_libsecret',
  },
}))

import { SecureStore, hasCredential, type StoredIdentity } from './secure-store'

let dir = ''
let file = ''
let store: SecureStore

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tporter-secure-store-'))
  file = path.join(dir, 'identity.bin')
  store = new SecureStore(file)
  electronState.available = true
})

afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true })
})

const retained: StoredIdentity = {
  deviceKey: 'device-key',
  peerId: 'peer-1',
  deviceName: 'workstation',
}

describe('SecureStore installation identity', () => {
  it('loads a retained identity without a login credential', async () => {
    await store.save(retained)

    await expect(store.load()).resolves.toEqual(retained)
    expect(hasCredential(await store.load())).toBe(false)
  })

  it('reports signed in only when the center and credential are present', async () => {
    const linked: StoredIdentity = {
      ...retained,
      center: '/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWTest',
      credential: 'credential',
      centerPublicKey: 'center-public-key',
      deviceId: 9,
    }
    await store.save(linked)

    const loaded = await store.load()
    expect(hasCredential(loaded)).toBe(true)
    expect(loaded).toMatchObject({ center: linked.center, credential: 'credential' })
  })

  it('rejects a file without a device key', async () => {
    fs.writeFileSync(
      file,
      Buffer.from(
        JSON.stringify({
          deviceName: 'workstation',
          center: '/ip4/127.0.0.1/udp/4001/quic-v1/p2p/12D3KooWTest',
          credential: 'credential',
        }),
      ),
    )

    await expect(store.load()).resolves.toBeNull()
  })

  it('does not attach a refreshed credential to a signed-out identity', async () => {
    await store.save(retained)

    await store.updateCredential('refreshed-credential')

    await expect(store.load()).resolves.toEqual(retained)
  })

  it('uses async safeStorage availability', async () => {
    electronState.available = true
    await expect(store.available()).resolves.toBe(true)

    electronState.available = false
    await expect(store.load()).resolves.toBeNull()
    await expect(store.save(retained)).rejects.toThrow('system secure storage')
  })
})
