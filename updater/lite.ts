import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'

const MiB = 1024 * 1024

// Each payload is {v:4|6, data:base64, labels:[country, ASN, operator][]}.
// A row contains the first address (4 or 16 bytes) and a zero-based 16-bit
// label index in network byte order. 65535 marks an uncovered interval.
// The next start ends the previous interval, even across shard boundaries.
export function buildLite(csv: Uint8Array) {
  if (csv.byteLength < 64 || csv.byteLength > 480 * MiB) throw Error('Invalid Lite CSV size')
  const result = spawnSync(
    process.platform === 'win32' ? 'python' : 'python3',
    ['-I', '-S', '-B', fileURLToPath(new URL('./lite.py', import.meta.url))],
    { input: csv, timeout: 240000, maxBuffer: 96 * MiB, windowsHide: true },
  )
  if (result.error || result.status !== 0) throw Error('Unable to validate the IPinfo Lite CSV with Python 3')
  const shards: Record<string, string> = {}
  const uploads = new Map<string, string>()
  const rows = result.stdout
  let start = 0
  const decoder = new TextDecoder('utf-8', { fatal: true })
  while (start < rows.length) {
    const end = rows.indexOf(10, start)
    if (end < 0 || end - start > 496050) throw Error('Invalid Lite partition frame')
    const line = decoder.decode(rows.subarray(start, end))
    start = end + 1
    const total = /^total ([1-9]\d{0,6}) (\d{1,7})$/.exec(line)
    if (total) {
      if (start !== rows.length || !uploads.size || Buffer.byteLength(JSON.stringify(shards)) > 46000)
        throw Error('Invalid Lite manifest')
      return { count: Number(total[1]), excluded: Number(total[2]), shards, uploads }
    }
    const space = line.indexOf(' ')
    const key = line.slice(0, space)
    const body = line.slice(space + 1)
    if (
      !/^n(?:4[a-f0-9]{8}|6[a-f0-9]{32})$/.test(key) ||
      Object.hasOwn(shards, key) ||
      uploads.size >= 430 ||
      Buffer.byteLength(body) > 496000
    )
      throw Error('Unexpected Lite partition')
    const hash = createHash('sha256').update(body).digest('hex')
    shards[key] = hash
    uploads.set(hash, body)
  }
  throw Error('Missing Lite summary')
}
