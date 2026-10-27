// Build-host compatibility shim.
//
// Some hardened Windows hosts block `powershell.exe -EncodedCommand`, which
// electron-builder 26 uses to collect npm dependencies (it spawns PowerShell to
// run `npm list`). build-windows.ps1 loads this preload only when it detects
// that policy and forces electron-builder's built-in traversal collector, which
// walks node_modules directly without spawning PowerShell.
'use strict'

const path = require('node:path')

const packagerPath = path.join(
  __dirname,
  '..',
  'node_modules',
  'app-builder-lib',
  'out',
  'packager.js',
)
const { Packager } = require(packagerPath)

if (!Packager || typeof Packager.prototype?.getPackageManager !== 'function') {
  console.error('[electron-builder-compat] unsupported app-builder-lib layout; patch not applied')
  process.exitCode = 1
} else {
  Packager.prototype.getPackageManager = async () => 'traversal'
  console.error('[electron-builder-compat] using traversal node_modules collector')
}
