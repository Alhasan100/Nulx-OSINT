import { createHash } from 'node:crypto'
import type { Row } from './format.ts'

// Only these four CC0 datasets are supported. In particular, Aprensec's IP
// and domain lists are third-party material, outside this import policy.
// https://www.aprensec.com/docs/threat-data • https://2workly.com/feeds
export const additionalDownloads = {
  aprensec: 'https://www.aprensec.com/feeds/hashes/malware/aprensec-malware.csv',
  workip: 'https://2workly.com/feeds/csv/ip.csv',
  workdomain: 'https://2workly.com/feeds/csv/domain.csv',
  workhash: 'https://2workly.com/feeds/csv/hash.csv',
} as const

type Source = keyof typeof additionalDownloads
type Add = (kind: string, input: unknown, row: Row | 1) => void
const hashSize = { md5: 32, sha1: 40, sha256: 64 } as const
const aprensec = 'sha256 sha1 md5 family file_type research clamav yara first_seen listed'.split(' ')
const workly = 'value type description report_title report_url published_at tlp'.split(' ')

function check(ok: unknown, reason: string): asserts ok {
  if (!ok) throw Error(reason)
}

// Quoted commas, literal double quotes and line breaks in report descriptions
// must not shift the column the parser treats as an indicator.
function* csv(body: string) {
  check(body.length <= 16 * 1024 * 1024 && !body.includes('\0'), 'Invalid CSV size or content')
  const field = /(?:"((?:[^"]|"")*)"|([^",\r\n]*))(,|\r?\n|$)/y
  let offset = body.charCodeAt(0) === 0xfeff ? 1 : 0
  let row: string[] = []
  let count = 0
  while (offset < body.length) {
    field.lastIndex = offset
    const match = field.exec(body)
    check(match && match[0].length <= 16_384 && row.length < 20, 'Invalid CSV field')
    offset = field.lastIndex
    row.push((match[1] !== undefined ? match[1].replaceAll('""', '"') : match[2]).trim())
    if (match[3] === ',') {
      if (offset < body.length) continue
      row.push('')
    }
    if (row.length !== 1 || row[0]) {
      check(++count <= 40_001, 'CSV row limit exceeded')
      yield row
    }
    row = []
  }
}

function time(value: string, now: number) {
  const match = /^(\d{4}-\d\d-\d\d)(?:[ T](\d\d:[0-5]\d:[0-5]\d(?:\.\d{1,9})?)(Z|[+-]\d\d:?\d\d)?)?$/.exec(value)
  check(match && new Date(match[1]).toJSON()?.slice(0, 10) === match[1], 'Invalid record date')
  const stamp = Date.parse(match[2] ? `${match[1]}T${match[2]}${match[3] || 'Z'}` : match[1])
  check(
    stamp > 0 && stamp <= now + 300_000 && (!match[2] || Number(match[2].slice(0, 2)) < 24),
    'Unexpected record date',
  )
  return match[2] ? new Date(stamp).toISOString() : match[1]
}

function hash(value: string, algorithm: string) {
  check(
    Object.hasOwn(hashSize, algorithm) &&
      value.length === hashSize[algorithm as keyof typeof hashSize] &&
      /^[a-f0-9]+$/i.test(value),
    'Unexpected file hash or algorithm',
  )
  return value.toLowerCase()
}

function label(value: string) {
  // Avoid publishing links, paths, arbitrary commentary or control characters.
  return /^[a-z0-9][a-z0-9 ._()+:-]{0,47}$/i.test(value) && !value.includes('..') ? value : ''
}

function fileRecord(fields: Record<string, string>, now: number, add: Add) {
  const observed = time(fields.first_seen, now)
  const listed = time(fields.listed, now)
  const category = [label(fields.family), label(fields.file_type), `Listed ${listed}`].filter(Boolean).join(' · ')
  // One source may provide up to three fingerprints for the same file.
  // Never treat corroborating tools as independent sources.
  for (const algorithm of ['sha256', 'sha1', 'md5']) {
    if (!fields[algorithm] && algorithm !== 'sha256') continue
    add('hash', hash(fields[algorithm], algorithm), { observed, category })
  }
}

function report(id: Exclude<Source, 'aprensec'>, fields: Record<string, string>, now: number, add: Add) {
  check(/^(?:tlp[:_ -]\s*)?clear$/i.test(fields.tlp), 'Report is not marked public')
  check(fields.report_url && fields.report_title && fields.value, 'Incomplete report metadata')
  // Only a digest of the publisher's reference leaves this parser. Never
  // follow a link supplied by a report or retain its original description.
  const origin = `work-${createHash('sha256').update(fields.report_url).digest('hex').slice(0, 24)}`
  const published = time(fields.published_at, now)
  // The matcher uses this date solely to age records and removes "observed"
  // before serializing public evidence. The source has no observation time.
  const row = { origin, observed: published, category: `Report published · ${published}` }
  const type = fields.type.toLowerCase().replace(/[-_ ]/g, '')
  if (id === 'workhash') {
    add('hash', hash(fields.value, type), row)
  } else if (id === 'workdomain') {
    check(['domain', 'hostname'].includes(type) && !/[\s/,;<>@]/.test(fields.value), 'Unexpected report domain')
    add('domain', fields.value, row)
  } else {
    check(
      ['ip', 'ipv4', 'ipv6', 'ipsrc', 'ipdst'].includes(type) && !/[\s/,;<>@]/.test(fields.value),
      'Unexpected report IP',
    )
    add('ip', fields.value, row)
  }
}

export function prepareAdditional(id: Source, body: string, now: number, add: Add): string | undefined {
  check(Object.hasOwn(additionalDownloads, id), 'Unexpected source')
  const expected = id === 'aprensec' ? aprensec : workly
  let header: string[] | undefined
  let count = 0
  for (const line of csv(body)) {
    if (!header) {
      header = line.map((name) => name.toLowerCase())
      check(
        header.length === expected.length && expected.every((name) => header?.includes(name)),
        'Invalid CSV header',
      )
      continue
    }
    check(line.length === header.length, 'Invalid CSV field count')
    const fields = Object.fromEntries(header.map((key, index) => [key, line[index]]))
    if (id === 'aprensec') fileRecord(fields, now, add)
    else report(id, fields, now, add)
    count++
  }
  check(count > 0, 'No additional records')
  // Neither CSV includes a reliable list timestamp. Leave this to the
  // importer's validated Last-Modified header, separate from record times.
  return undefined
}
