import assert from 'node:assert/strict'
import test from 'node:test'
import { prepare, sha } from '../updater/import.ts'
import { type additionalDownloads, prepareAdditional } from '../updater/additional.ts'

const clock = Date.parse('2026-12-13T00:00:00Z')
const header = 'sha256,sha1,md5,family,file_type,research,clamav,yara,first_seen,listed'
const workHeader = 'value,type,description,report_title,report_url,published_at,tlp'
const digests = ['AB'.repeat(32), 'CD'.repeat(20), 'EF'.repeat(16)]
const fields = [
  digests[0],
  digests[1],
  digests[2],
  'Sample',
  'Windows program',
  '1',
  '1',
  '0',
  '2026-10-09',
  '2026-12-12',
]
const aprensec = (row = fields) => [header, row.join(',')].join('\n')
const work = (value: string, type: string) =>
  [
    workHeader,
    [
      value,
      type,
      '"Confidential detail, ""quoted""\r\ncontinued"',
      'Test report',
      'https://example.org/report',
      '2026-12-11T12:15:00+02:00',
      'TLP:CLEAR',
    ].join(','),
  ].join('\r\n')

function capture(id: keyof typeof additionalDownloads, data: string) {
  const values: { kind: string; input: unknown; observed?: string; category?: string; origin?: string }[] = []
  const updated = prepareAdditional(id, data, clock, (kind, input, row) => {
    assert.notEqual(row, 1)
    if (row !== 1) values.push({ kind, input, ...row })
  })
  assert.equal(updated, undefined)
  return values
}

test('Aprensec accepts three exact digests or SHA-256 by itself, retaining first seen and listing dates', () => {
  const files = capture('aprensec', `\ufeff${aprensec()}\r\n`)
  assert.deepEqual(
    files.map((item) => item.input),
    digests.map((value) => value.toLowerCase()),
  )
  for (const file of files) {
    assert.equal(file.kind, 'hash')
    assert.equal(file.observed, '2026-10-09')
    assert.equal(file.category, 'Sample · Windows program · Listed 2026-12-12')
  }
  const sparse = fields.slice()
  sparse[1] = sparse[2] = ''
  sparse[3] = 'https://example.org/'
  const one = capture('aprensec', aprensec(sparse))
  assert.equal(one.length, 1)
  assert.doesNotMatch(JSON.stringify(one), /example/)
})

test('importer deduplicates all three hash lengths and indexes only typed digest keys', () => {
  const index = prepare('aprensec', `${aprensec()}\n${fields.join(',')}`, clock)
  assert.equal(index.count, 3)
  assert.equal(index.excluded, 0)
  const keys = [...index.shards.values()].flatMap((shard) => Object.keys(shard))
  for (const digest of digests) {
    assert.ok(keys.includes(sha(`hash\0${digest.toLowerCase()}`)))
    assert.ok(!keys.includes(sha(`certificate\0${digest.toLowerCase()}`)))
  }
  const report = prepare('workhash', work(digests[1], 'SHA-1'), clock)
  assert.equal(report.count, 1)
  assert.doesNotMatch(JSON.stringify([...report.shards.values()]), /example\.org|Confidential|continued/)
  assert.throws(() => prepare('workip', work('192.0.2.10', 'IPv4'), clock))
  assert.throws(() => prepare('workdomain', work('example.org', 'domain'), clock))
})

test('2Workly exports only a report digest, typed indicator and labeled publication date', () => {
  for (const [kind, id, value, type] of [
    ['ip', 'workip', '192.0.2.10', 'IPv4'],
    ['ip', 'workip', '2001:db8::1', 'IPv6'],
    ['domain', 'workdomain', 'example.org', 'domain'],
    ['hash', 'workhash', digests[0], 'SHA-256'],
    ['hash', 'workhash', digests[1], 'SHA-1'],
    ['hash', 'workhash', digests[2], 'MD5'],
  ] as const) {
    const rows = capture(id, work(value, type))
    assert.equal(rows.length, 1)
    assert.equal(rows[0].kind, kind)
    assert.equal(rows[0].input, value.toLowerCase())
    assert.equal(rows[0].category, 'Report published · 2026-12-11T10:15:00.000Z')
    assert.match(rows[0].origin ?? '', /^work-[a-f0-9]{24}$/)
    assert.doesNotMatch(JSON.stringify(rows), /https|Test report|Confidential|continued/)
  }
})

test('schema drift, partial CSV, wrong algorithms, unsupported TLP and invalid dates fail closed', () => {
  for (const data of [
    '',
    header,
    aprensec().replace('family', 'file_type'),
    aprensec().replaceAll(',', ';'),
    aprensec().replace(digests[0], digests[1]),
    aprensec().replace('Sample', '"unclosed'),
    aprensec().replace('2026-10-09', '2026-02-31'),
    aprensec().replace('2026-10-09', '2099-12-10'),
    aprensec().replace('Sample', 'Sample\0'),
    `${aprensec()},extra`,
  ])
    assert.throws(() => capture('aprensec', data))
  const report = work(digests[0], 'sha256')
  for (const data of [
    report.replace('TLP:CLEAR', 'TLP:RED'),
    report.replace('TLP:CLEAR', ''),
    report.replace('sha256', 'md5'),
    report.replace(digests[0], 'do-not-echo'),
    report.replace('T12:15', 'T24:15'),
    report.replace('2026-12-11', '2026-12-33'),
  ])
    assert.throws(
      () => capture('workhash', data),
      (error) => error instanceof Error && !error.message.includes('do-not-echo'),
    )
  assert.throws(() => capture('workip', work('192.0.2.10', 'domain')))
  assert.throws(() => capture('workdomain', work('https://example.org/', 'domain')))
})
