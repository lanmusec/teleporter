import { existsSync, readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { userDevicePath, userDevicesPath } from './user-devices'

describe('user device API paths', () => {
  it('builds user-scoped device paths', () => {
    expect(userDevicesPath(3)).toBe('/v1/users/3/devices')
    expect(userDevicePath(3, 12)).toBe('/v1/users/3/devices/12')
  })
})

describe('removed top-level devices page', () => {
  it('has no top-level route, navigation item, or page', () => {
    const app = readFileSync(new URL('./App.tsx', import.meta.url), 'utf8')
    const layout = readFileSync(new URL('./layout/ConsoleLayout.tsx', import.meta.url), 'utf8')
    expect(app).not.toContain("path=\"/devices\"")
    expect(app).not.toContain("pages/Devices")
    expect(layout).not.toContain("key: '/devices'")
    expect(existsSync(new URL('./pages/Devices.tsx', import.meta.url))).toBe(false)
  })
})
