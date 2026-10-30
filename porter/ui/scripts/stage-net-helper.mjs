import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const packageRoot = path.resolve(scriptDir, '..')
const repoRoot = path.resolve(packageRoot, '..', '..')
const isWindows = process.platform === 'win32'
const name = isWindows ? 'tporter-net-helper.exe' : 'tporter-net-helper'
const candidates = [
  process.env.TPORTER_NETHELPER_BIN,
  path.join(repoRoot, 'bin', name),
].filter(Boolean)

function argValue(flag) {
  const args = process.argv.slice(2)
  for (let i = 0; i < args.length; i++) {
    if (args[i] === `--${flag}`) return args[i + 1]
    if (args[i].startsWith(`--${flag}=`)) return args[i].slice(flag.length + 3)
  }
  return undefined
}

function normalizeArch(value) {
  if (value === 'arm64') return 'arm64'
  if (value === 'x64' || value === 'amd64') return 'amd64'
  throw new Error(`unsupported architecture: ${value} (only x64/arm64 are supported)`)
}

const source = candidates.find((p) => fs.existsSync(p))
if (!source) {
  console.error(
    `TUN net-helper binary not found; run make build or the platform build script first, or set TPORTER_NETHELPER_BIN. Looked in:\n${candidates.join('\n')}`,
  )
  process.exit(1)
}
const destDir = path.join(packageRoot, 'resources', 'net-helper')
fs.mkdirSync(destDir, { recursive: true })
// The same workspace may have staged another platform before; never bundle
// the other platform's helper. Keep Windows Wintun files when they pass the
// arch/SHA checks below so an offline rebuild does not re-download them.
const stale = ['tporter-net-helper', 'tporter-net-helper.exe']
if (!isWindows) stale.push('wintun.dll', 'wintun.json', 'WINTUN-LICENSE.txt')
for (const name of stale) {
  fs.rmSync(path.join(destDir, name), { force: true })
}
const dest = path.join(destDir, name)
fs.copyFileSync(source, dest)
if (!isWindows) fs.chmodSync(dest, 0o755)
console.log(`staged ${source} -> ${dest}`)

if (!isWindows) process.exit(0)

// Wintun must use the official signed DLL and match the architecture of this build.
const arch = normalizeArch(
  argValue('arch') ?? process.env.TPORTER_TARGET_ARCH ?? process.arch,
)
const wintunPath = path.join(destDir, 'wintun.dll')
const metaPath = path.join(destDir, 'wintun.json')
if (process.env.TPORTER_WINTUN_DLL) {
  const override = process.env.TPORTER_WINTUN_DLL
  if (!fs.existsSync(override)) {
    console.error(`TPORTER_WINTUN_DLL does not exist: ${override}`)
    process.exit(1)
  }
  fs.copyFileSync(override, wintunPath)
  console.log(`staged ${override} -> ${wintunPath} (skipped official version verification)`)
  process.exit(0)
}
function readMeta() {
  if (!fs.existsSync(metaPath)) return null
  try {
    return JSON.parse(fs.readFileSync(metaPath, 'utf8'))
  } catch {
    return null
  }
}

const current = readMeta()
if (!fs.existsSync(wintunPath) || !current || current.arch !== arch) {
  const target = arch === 'amd64' ? 'x64' : 'arm64'
  console.log(`wintun.dll is missing or has the wrong architecture; run fetch-wintun --arch ${target}`)
  const result = spawnSync(
    process.execPath,
    [path.join(scriptDir, 'fetch-wintun.mjs'), '--arch', target],
    { stdio: 'inherit' },
  )
  if (result.status !== 0) process.exit(result.status ?? 1)
}
const meta = readMeta()
if (!meta) {
  console.error('missing resources/net-helper/wintun.json; run npm run fetch-wintun again.')
  process.exit(1)
}
if (meta.arch !== arch) {
  console.error(
    `wintun.dll architecture is ${meta.arch}, but this build needs ${arch}; run npm run fetch-wintun -- --arch ${arch === 'amd64' ? 'x64' : 'arm64'}.`,
  )
  process.exit(1)
}
const actual = crypto.createHash('sha256').update(fs.readFileSync(wintunPath)).digest('hex')
if (actual !== meta.sha256) {
  console.error(`wintun.dll checksum mismatch: expected ${meta.sha256}, got ${actual}`)
  process.exit(1)
}
console.log(`verified wintun ${meta.version} ${arch} sha256=${actual}`)

