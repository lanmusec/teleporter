import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  darwinLaunchCommand,
  HelperManager,
  helperVersionMatches,
  windowsInstallScript,
} from './helper-manager'

const dirs: string[] = []

afterEach(() => {
  vi.unstubAllEnvs()
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

describe('HelperManager.init', () => {
  it('probes instead of treating supported platforms as unsupported', async () => {
    if (!['linux', 'darwin', 'win32'].includes(process.platform)) return
    if (process.env.TPORTER_DISABLE_HELPER === '1') return
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tporter-helper-test-'))
    dirs.push(dir)
    // Keep the test hermetic: do not probe a helper that may be running on the
    // developer machine under the default endpoint.
    const missingEndpoint =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\tporter-helper-test-missing-${process.pid}`
        : path.join(dir, 'missing-control.sock')
    vi.stubEnv('TPORTER_NETHELPER_ENDPOINT', missingEndpoint)
    vi.stubEnv('TPORTER_NETHELPER_TOKEN_FILE', path.join(dir, 'missing.token'))
    const helper = new HelperManager({
      userDataDir: dir,
      appVersion: 'test',
      helperPath: path.join(dir, 'missing-net-helper'),
      log: () => undefined,
      logFile: path.join(dir, 'nethelper.log'),
    })

    expect(helper.getState().phase).not.toBe('unsupported')
    await expect(helper.init()).resolves.toMatchObject({ phase: 'not_installed' })
  })

  it('treats Windows as a supported service platform', () => {
    if (process.platform !== 'win32') return
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tporter-helper-test-'))
    dirs.push(dir)
    vi.stubEnv('TPORTER_DISABLE_HELPER', '')
    delete process.env.TPORTER_NETHELPER_ENDPOINT
    delete process.env.TPORTER_NETHELPER_TOKEN_FILE
    const helper = new HelperManager({
      userDataDir: dir,
      appVersion: 'test',
      helperPath: path.join(dir, 'missing-net-helper'),
      log: () => undefined,
      logFile: path.join(dir, 'nethelper.log'),
    })
    expect(helper.getState()).toMatchObject({
      phase: 'not_installed',
      endpoint: '\\\\.\\pipe\\tporter-nethelper-control',
    })
  })
})

describe('helperVersionMatches', () => {
  it('enforces the packaged Windows service version', () => {
    expect(helperVersionMatches('0.1.0', '0.1.0', true, 'win32')).toBe(true)
    expect(helperVersionMatches('0.0.9', '0.1.0', true, 'win32')).toBe(false)
    expect(helperVersionMatches(undefined, '0.1.0', true, 'win32')).toBe(false)
    expect(helperVersionMatches('0.0.9', '0.1.0', false, 'win32')).toBe(true)
    expect(helperVersionMatches('0.0.9', '0.1.0', true, 'linux')).toBe(true)
  })
})

describe('windowsInstallScript', () => {
  it('quotes the helper path and passes the user SID through UAC', () => {
    const script = windowsInstallScript(
      'C:\\Program Files\\tporter\\resources\\net-helper\\tporter-net-helper.exe',
      'S-1-5-21-1-2-3-1001',
    )
    expect(script).toContain('-Verb RunAs')
    expect(script).toContain("'install-service'")
    expect(script).toContain("'--allow-sid'")
    expect(script).toContain("'S-1-5-21-1-2-3-1001'")
    expect(script).toContain("'C:\\Program Files\\tporter\\resources\\net-helper\\tporter-net-helper.exe'")
  })
})

describe('darwinLaunchCommand', () => {
  it('quotes the log redirect exactly once', () => {
    const command = darwinLaunchCommand(
      '/Applications/tporter.app/Contents/Resources/net-helper/tporter-net-helper',
      ['run', '--state-dir', '/var/db/tporter-nethelper-502', '--token-file', '/Users/zgq/Library/Application Support/tporter/nethelper.token'],
      '/Users/zgq/Library/Application Support/tporter/nethelper.log',
    )
    expect(command).toBe(
      "'/Applications/tporter.app/Contents/Resources/net-helper/tporter-net-helper' 'run' '--state-dir' '/var/db/tporter-nethelper-502' '--token-file' '/Users/zgq/Library/Application Support/tporter/nethelper.token' >> '/Users/zgq/Library/Application Support/tporter/nethelper.log' 2>&1 &",
    )
    expect(command).not.toContain("''")
  })
})
