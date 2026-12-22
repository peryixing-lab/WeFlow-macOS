import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { test } from 'node:test'

const checksums = createRequire(import.meta.url)('../../tools/release-checksums.cjs')

test('release checksums identify only newly built arm64 archives by basename', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'weflow checksums-'))
  t.after(() => rm(dir, { recursive: true, force: true }))
  const archives = ['dmg', 'zip'].map(ext => join(dir, 'WeFlow-Lite-1.7.0-arm64.' + ext))
  const stale = join(dir, 'previous-arm64.zip')
  for (const path of [...archives, stale]) await writeFile(path, 'abc')
  const paths = await checksums({ artifactPaths: [...archives, archives[0] + '.blockmap'] })
  assert.deepEqual(paths, archives.map(path => path + '.sha256'))
  assert.equal((await readdir(dir)).length, 5)
  for (const path of archives) {
    assert.equal(await readFile(path + '.sha256', 'utf8'),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  ' + basename(path) + '\n')
  }
})
