/** Builds the open-source Rust runtime binary for macOS and stages it into apps/desktop resources. */
import { spawnSync } from 'node:child_process'
import { chmodSync, copyFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

if (process.platform !== 'darwin') {
  throw new Error('tools/build-macos-engine.mjs supports macOS (darwin) only')
}

const root = fileURLToPath(new URL('../', import.meta.url))
const manifestPath = join(root, 'engine', 'Cargo.toml')
const releaseBin = join(root, 'engine', 'target', 'release', 'weflow-lite-runtime-release')
const payloadDir = join(root, 'apps', 'desktop', 'resources', 'runtime', 'runtime-payload')
const stagedBin = join(payloadDir, 'weflow-lite-runtime-release')

const build = spawnSync('cargo', ['build', '--locked', '--release', '--manifest-path', manifestPath], {
  cwd: root,
  stdio: 'inherit'
})
if (build.error) throw build.error
if (build.status !== 0) {
  process.exit(build.status ?? 1)
}

mkdirSync(payloadDir, { recursive: true })
copyFileSync(releaseBin, stagedBin)
chmodSync(stagedBin, 0o755)
console.log(`Staged macOS runtime binary: ${stagedBin}`)
