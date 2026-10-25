import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { darwinLaunchCommand, HelperManager } from './helper-manager'

const dirs: string[] = []

afterEach(() => {
  vi.unstubAllEnvs()
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

describe('HelperManager.init', () => {
  it('probes instead of treating supported platforms as unsupported', async () => {
    if (process.platform !== 'linux' && process.platform !== 'darwin') return
    if (process.env.TPORTER_DISABLE_HELPER === '1') return
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tporter-helper-test-'))
    dirs.push(dir)
    // Keep the test hermetic: do not probe a helper that may be running on the
    // developer machine under the default per-UID socket path.
    vi.stubEnv('TPORTER_NETHELPER_ENDPOINT', path.join(dir, 'missing-control.sock'))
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
