import { describe, expect, it } from 'vitest'
import { FALLBACK_DEVICE_NAME, MAX_DEVICE_NAME_CHARS, deviceNameFromHostname } from './device-name'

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
})
