import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { parse } from './normalize.ts'

const MiB = 1024 * 1024
type Organization = {
  organization: string
  country: string
  kind: string
  ror: string
  relation: 'domain' | 'website'
}

function hash(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

function normalizeHost(input: string, relation: Organization['relation']) {
  if (!input || input.length > 1024 || /[\s\p{Cc}\p{Cf}%\\[\]()]/u.test(input)) return
  let host = input
  if (relation === 'website') {
    // Restrict indirect evidence to a root website. A page on a shared server
    // gives no evidence about the other tenants or the server's parent domain.
    const root = /^https?:\/\/([^/?#@:]+)\/?$/i.exec(input)
    if (!root) return
    host = root[1].replace(/^www\./i, '')
  }
  try {
    const entry = parse(host, 'domain')
    if (!entry.local && entry.domain) return { host: entry.value, site: entry.domain }
  } catch {
    return
  }
}

type Claim = { site: string; row: Organization | null; relation: Organization['relation'] }
function claim(index: Map<string, Claim>, name: string, row: Organization) {
  const key = normalizeHost(name.trim(), row.relation)
  if (!key) return false
  const prior = index.get(key.host)
  if (!prior || (row.relation === 'domain' && prior.relation === 'website')) {
    index.set(key.host, { site: key.site, row, relation: row.relation })
  } else if (prior.relation === row.relation && prior.row?.ror !== row.ror) {
    // A tie remains ambiguous even if one of its claimants appears again.
    prior.row = null
  }
  return true
}

export function buildRor(gzip: Uint8Array) {
  if (gzip.byteLength < 22 || gzip.byteLength > 64 * MiB || gzip[0] !== 0x50 || gzip[1] !== 0x4b)
    throw Error('Invalid ROR archive')
  const csv = spawnSync(
    process.platform === 'win32' ? 'python' : 'python3',
    ['-I', '-S', '-B', fileURLToPath(new URL('./ror.py', import.meta.url))],
    { input: gzip, windowsHide: true, maxBuffer: 80 * MiB, timeout: 90000 },
  )
  if (csv.error || csv.status !== 0) throw Error('Unable to validate the ROR CSV archive with Python 3')
  const text = new TextDecoder('utf-8', { fatal: true }).decode(csv.stdout)
  const claims = new Map<string, Claim>()
  let excluded = 0
  for (const line of text.split('\n')) {
    if (!line) continue
    const [identifier, status, organization, country, kinds, domains, websites]: string[] = JSON.parse(line)
    const ror = /^https:\/\/ror\.org\/(0[a-hjkmnp-tv-z0-9]{6}\d{2})$/.exec(identifier)?.[1]
    if (!ror || !['active', 'inactive', 'withdrawn'].includes(status)) throw Error('Unexpected ROR record')
    if (
      status !== 'active' ||
      !organization ||
      organization.length > 256 ||
      /[\p{Cc}\p{Cf}]/u.test(organization) ||
      !/^[A-Z]{2}$/.test(country) ||
      !/^[a-z]+(?:;\s*[a-z]+)*$/.test(kinds) ||
      kinds.length > 100
    ) {
      excluded++
      continue
    }
    const kind = kinds
      .split(/;\s*/)
      .map((s) => s[0].toUpperCase() + s.slice(1))
      .join(', ')
    const data = { organization, country, kind, ror }
    let useful = false
    for (const domain of domains.split(';')) {
      if (claim(claims, domain, { ...data, relation: 'domain' })) useful = true
    }
    for (const website of websites.split(';')) {
      if (claim(claims, website, { ...data, relation: 'website' })) useful = true
    }
    if (!useful) excluded++
  }
  const groups = new Map<string, Record<string, Organization>>()
  let count = 0
  for (const [host, { site, row }] of claims) {
    if (!row) {
      excluded++
      continue
    }
    // Group siblings together for storage only. Always match the exact host.
    const id = 's' + hash(site).slice(0, 2)
    const rows = groups.get(id) ?? {}
    rows[hash('domain\0' + host)] = row
    groups.set(id, rows)
    count++
  }
  if (!count) throw Error('No eligible ROR records')
  const shards: Record<string, string> = {}
  const uploads = new Map<string, string>()
  for (const [id, rows] of groups) {
    const encoded = JSON.stringify(
      Object.fromEntries(
        Object.keys(rows)
          .sort()
          .map((key) => [key, rows[key]]),
      ),
    )
    if (Buffer.byteLength(encoded) > MiB) throw Error('Oversized ROR partition')
    const digest = hash(encoded)
    shards[id] = digest
    uploads.set(digest, encoded)
  }
  return { count, excluded, shards, uploads }
}
