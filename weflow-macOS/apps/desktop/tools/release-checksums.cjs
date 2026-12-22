const { createHash } = require('node:crypto')
const { createReadStream } = require('node:fs')
const { writeFile } = require('node:fs/promises')
const { basename } = require('node:path')

// Only hash archives produced in this run. The output folder can contain older releases.
module.exports = async ({ artifactPaths }) => {
  const checksums = []
  for (const path of artifactPaths) {
    if (!/-arm64\.(dmg|zip)$/.test(path)) continue
    const hash = createHash('sha256')
    for await (const chunk of createReadStream(path)) hash.update(chunk)
    const checksum = path + '.sha256'
    await writeFile(checksum, `${hash.digest('hex')}  ${basename(path)}\n`)
    checksums.push(checksum)
  }
  return checksums
}
