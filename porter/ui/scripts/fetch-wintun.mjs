// Download the official prebuilt Wintun DLL, verify the pinned version and SHA256,
// then place it under resources/net-helper.
// Do not modify or re-sign the DLL; the Authenticode signature of wintun.dll is
// provided by WireGuard LLC.
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const VERSION = '0.14.1'
const ZIP_URL = `https://www.wintun.net/builds/wintun-${VERSION}.zip`
const ZIP_SHA256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
const DEFAULTS = {
  amd64: {
    member: 'wintun/bin/amd64/wintun.dll',
    sha256: 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
  },
  arm64: {
    member: 'wintun/bin/arm64/wintun.dll',
    sha256: 'f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80',
  },
}

const scriptDir = path.dirname(fileURLToPath(import.meta.url))
const packageRoot = path.resolve(scriptDir, '..')
const destDir = path.join(packageRoot, 'resources', 'net-helper')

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

function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex')
}

function fail(message) {
  console.error(`fetch-wintun: ${message}`)
  process.exit(1)
}

async function download(file) {
  console.log(`downloading ${ZIP_URL}`)
  const response = await fetch(ZIP_URL, { redirect: 'follow' })
  if (!response.ok) fail(`download failed: HTTP ${response.status} ${response.statusText}`)
  fs.writeFileSync(file, Buffer.from(await response.arrayBuffer()))
}

function extract(zipPath, dest) {
  fs.mkdirSync(dest, { recursive: true })
  if (process.platform === 'win32') {
    const quote = (value) => `'${value.replace(/'/g, "''")}'`
    const command = `Expand-Archive -LiteralPath ${quote(zipPath)} -DestinationPath ${quote(dest)} -Force`
    const result = spawnSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', command],
      { encoding: 'utf8' },
    )
    if (result.status !== 0) fail(`extract failed: ${result.stderr || result.stdout || result.status}`)
    return
  }
  const result = spawnSync('unzip', ['-q', '-o', zipPath, '-d', dest], { encoding: 'utf8' })
  if (result.error?.code === 'ENOENT') fail('unzip is missing; install unzip and retry')
  if (result.status !== 0) fail(`extract failed: ${result.stderr || result.stdout || result.status}`)
}

const arch = normalizeArch(
  argValue('arch') ?? process.env.TPORTER_TARGET_ARCH ?? process.arch,
)
const target = DEFAULTS[arch]
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tporter-wintun-'))
const explicitZip = process.env.TPORTER_WINTUN_ZIP
const zipPath = explicitZip ? path.resolve(explicitZip) : path.join(workDir, `wintun-${VERSION}.zip`)
const extractDir = path.join(workDir, 'extract')

try {
  if (!fs.existsSync(zipPath)) await download(zipPath)
  const zipSum = sha256File(zipPath)
  if (zipSum !== ZIP_SHA256) {
    fail(`ZIP checksum mismatch: expected ${ZIP_SHA256}, got ${zipSum} (${zipPath})`)
  }
  extract(zipPath, extractDir)
  const member = path.join(extractDir, target.member)
  if (!fs.existsSync(member)) fail(`archive is missing ${target.member}`)
  const dllSum = sha256File(member)
  if (dllSum !== target.sha256) {
    fail(`wintun.dll checksum mismatch: expected ${target.sha256}, got ${dllSum}`)
  }
  const license = path.join(extractDir, 'wintun', 'LICENSE.txt')
  if (!fs.existsSync(license)) fail('archive is missing wintun/LICENSE.txt')

  fs.mkdirSync(destDir, { recursive: true })
  fs.copyFileSync(member, path.join(destDir, 'wintun.dll'))
  fs.copyFileSync(license, path.join(destDir, 'WINTUN-LICENSE.txt'))
  fs.writeFileSync(
    path.join(destDir, 'wintun.json'),
    `${JSON.stringify(
      {
        version: VERSION,
        arch,
        sha256: dllSum,
        zip_sha256: ZIP_SHA256,
        source: ZIP_URL,
        license: 'WINTUN-LICENSE.txt',
      },
      null,
      2,
    )}\n`,
  )
  console.log(`staged official wintun ${VERSION} ${arch} -> ${destDir}`)
  console.log(`  wintun.dll sha256=${dllSum}`)
} finally {
  fs.rmSync(workDir, { recursive: true, force: true })
}
