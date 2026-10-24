import { describe, expect, it } from 'vitest'
import {
  FALLBACK_DEVICE_NAME,
  MAX_DEVICE_NAME_CHARS,
  deviceNameError,
  deviceNameFromHostname,
  suggestedDeviceName,
} from './device-name'

describe('device name defaults', () => {
  it('uses the first hostname label', () => {
    expect(deviceNameFromHostname('workstation.local')).toBe('workstation')
    expect(deviceNameFromHostname('PC-01.corp.example.com')).toBe('PC-01')
    expect(deviceNameFromHostname(' plain-host. ')).toBe('plain-host')
    expect(deviceNameFromHostname('host.')).toBe('host')
  })

  it('falls back for missing or local hostnames', () => {
    expect(deviceNameFromHostname('')).toBe(FALLBACK_DEVICE_NAME)
    expect(deviceNameFromHostname(undefined)).toBe(FALLBACK_DEVICE_NAME)
    expect(deviceNameFromHostname('localhost')).toBe(FALLBACK_DEVICE_NAME)
    expect(deviceNameFromHostname('LOCALHOST.local')).toBe(FALLBACK_DEVICE_NAME)
  })

  it('truncates long hostnames', () => {
    expect(deviceNameFromHostname('a'.repeat(100))).toHaveLength(MAX_DEVICE_NAME_CHARS)
  })

  it('prefers an existing identity, otherwise uses the current hostname', () => {
    expect(suggestedDeviceName('existing-device', 'host.local')).toBe('existing-device')
    expect(suggestedDeviceName(null, 'host.local')).toBe('host')
    expect(suggestedDeviceName(undefined, 'host.local')).toBe('host')
    expect(suggestedDeviceName(null, '')).toBe(FALLBACK_DEVICE_NAME)
  })

  it('validates empty, long, and multibyte names', () => {
    expect(deviceNameError('   ')).toBe('请输入设备名')
    expect(deviceNameError('好'.repeat(43))).toContain('128 字节')
    expect(deviceNameError('a'.repeat(MAX_DEVICE_NAME_CHARS))).toBeNull()
  })

  it('localizes validation messages', () => {
    expect(deviceNameError('   ', 'en')).toBe('Enter a device name')
    expect(deviceNameError('好'.repeat(43), 'en')).toContain('128 bytes')
    expect(deviceNameError('  ', 'zh-TW')).toBe('請輸入裝置名稱')
  })
})
