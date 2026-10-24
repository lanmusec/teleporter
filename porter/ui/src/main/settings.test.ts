import { describe, expect, it } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { SettingsStore } from './settings'
import { DEFAULT_SETTINGS } from '../shared/defaults'

describe('SettingsStore', () => {
  it('returns defaults for missing or corrupt files', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-settings-'))
    const file = path.join(dir, 'settings.json')
    const store = new SettingsStore(file)
    expect(store.load()).toEqual(DEFAULT_SETTINGS)
    fs.writeFileSync(file, '{bad json')
    expect(store.load()).toEqual(DEFAULT_SETTINGS)
  })

  it('saves and merges settings with a 0600 file', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-settings-'))
    const file = path.join(dir, 'settings.json')
    const store = new SettingsStore(file)
    store.save({ ...DEFAULT_SETTINGS, center: '/ip4/127.0.0.1/tcp/4001/p2p/abc', autoStart: true })
    const loaded = store.load()
    expect(loaded.center).toBe('/ip4/127.0.0.1/tcp/4001/p2p/abc')
    expect(loaded.autoStart).toBe(true)
    expect(fs.statSync(file).mode & 0o777).toBe(0o600)
  })

  it('normalizes unsupported language values', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-settings-'))
    const file = path.join(dir, 'settings.json')
    const store = new SettingsStore(file)
    fs.writeFileSync(file, JSON.stringify({ ...DEFAULT_SETTINGS, language: 'fr' }))
    expect(store.load().language).toBe('zh-CN')
    store.save({ ...DEFAULT_SETTINGS, language: 'zh-TW' })
    expect(store.load().language).toBe('zh-TW')
  })

  it('normalizes traffic mode and TUN DNS settings', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tp-settings-'))
    const file = path.join(dir, 'settings.json')
    const store = new SettingsStore(file)
    fs.writeFileSync(
      file,
      JSON.stringify({
        ...DEFAULT_SETTINGS,
        trafficMode: 'invalid',
        tunDnsFallback: 'yes',
        tunDnsSuffixes: ['.Corp.LAN.', 'corp.lan', 'bad..suffix'],
      }),
    )
    const loaded = store.load()
    expect(loaded.trafficMode).toBe('proxy')
    expect(loaded.tunDnsFallback).toBe(true)
    expect(loaded.tunDnsSuffixes).toEqual(['corp.lan'])
  })
})
