import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { SettingsStore } from './settings'
import { DEFAULT_SETTINGS } from '../shared/defaults'

describe('SettingsStore', () => {
  it('loads defaults and ignores removed proxy fields', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-settings-'))
    const file = path.join(dir, 'settings.json')
    fs.writeFileSync(
      file,
      JSON.stringify({
        language: 'en',
        center: '/ip4/1.2.3.4/tcp/1/p2p/x',
        deviceName: 'laptop',
        autoStart: true,
        closeToTray: false,
        socksListen: '127.0.0.1:1080',
        trafficMode: 'proxy',
      }),
    )
    const loaded = new SettingsStore(file).load()
    expect(loaded).toEqual({
      language: 'en',
      center: '/ip4/1.2.3.4/tcp/1/p2p/x',
      deviceName: 'laptop',
      autoStart: true,
      closeToTray: false,
      relayOnly: false,
    })
    expect('socksListen' in loaded).toBe(false)
    fs.rmSync(dir, { recursive: true, force: true })
  })

  it('round-trips settings with restrictive permissions', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-settings-'))
    const file = path.join(dir, 'settings.json')
    const store = new SettingsStore(file)
    expect(store.load()).toEqual(DEFAULT_SETTINGS)
    store.save({ ...DEFAULT_SETTINGS, deviceName: 'desk' })
    expect(store.load().deviceName).toBe('desk')
    if (process.platform !== 'win32') {
      expect(fs.statSync(file).mode & 0o777).toBe(0o600)
    }
    fs.rmSync(dir, { recursive: true, force: true })
  })
})
