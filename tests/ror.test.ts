import { strict as assert } from 'node:assert'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { buildRor } from '../updater/ror.ts'

// Generate small, synthetic archives in memory. All domain values are inert.
const script = String.raw`
import csv, io, json, sys, zipfile
rows,mode=json.loads(sys.stdin.buffer.read())
output=io.BytesIO()
data=io.StringIO()
writer=csv.writer(data)
writer.writerow(['id','status','names.types.ror_display','locations.geonames_details.country_code','types','domains','links.type.website'])
writer.writerows(rows)
raw=data.getvalue().encode('utf-8')
with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as z:
    name='v2.1-2026-01-01-ror-data.csv'
    if mode=='bad-path': name='../'+name
    if mode=='bad-utf': raw+=b'\xff'
    if mode=='duplicate': z.writestr('other.csv',raw)
    if mode=='expansion': raw+=b'0'*1048576
    z.writestr(name,raw)
sys.stdout.buffer.write(output.getvalue())
`

function archive(rows: string[][], mode = 'ok') {
  const child = spawnSync(
    process.platform === 'win32' ? 'python' : 'python3',
    ['-I', '-S', '-B', '-c', script],
    {
      input: JSON.stringify([rows, mode]),
      windowsHide: true,
      timeout: 10000,
    },
  )
  assert.equal(child.status, 0)
  return child.stdout
}

const hash = (value: string) => createHash('sha256').update(value).digest('hex')
const site = 'directory-fixture.org'
function record(id: number, domains: string, website = '', status = 'active') {
  return [
    'https://ror.org/' + String(id).padStart(9, '0'),
    status,
    'École, Example ' + id,
    'FR',
    'education; funder',
    domains,
    website,
  ]
}
function lookup(data: ReturnType<typeof buildRor>, host: string) {
  const digest = data.shards['s' + hash(site).slice(0, 2)]
  const body = data.uploads.get(digest)
  assert.ok(body)
  assert.equal(hash(body), digest)
  return JSON.parse(body)[hash('domain\0' + host)]
}

test('active explicit domains override website-only associations. Subdomains do not imply a parent', () => {
  const rows = [
    record(1, '', 'https://www.lab.' + site + '/'),
    record(2, 'LAB.' + site + '; second.' + site + '; lab.' + site),
    record(3, '', 'https://www.campus.' + site + '/'),
    record(4, 'retired.' + site, '', 'inactive'),
    record(5, '', 'https://' + site + '/faculty'),
    record(6, '', 'https://' + site + '/?section=faculty'),
    record(7, '', 'https://user@' + site),
    record(8, 'intranet.local; example.org; 192.0.2.10'),
  ]
  const data = buildRor(archive(rows))
  assert.equal(data.count, 3)
  assert.deepEqual(lookup(data, 'lab.' + site), {
    organization: 'École, Example 2',
    country: 'FR',
    kind: 'Education, Funder',
    ror: '000000002',
    relation: 'domain',
  })
  assert.equal(lookup(data, 'campus.' + site)?.relation, 'website')
  assert.equal(lookup(data, site), undefined)
  assert.equal(lookup(data, 'retired.' + site), undefined)
  assert.equal(lookup(data, 'child.lab.' + site), undefined)
  assert.equal(lookup(data, 'second.' + site)?.ror, '000000002')
  assert.deepEqual(buildRor(archive([...rows].reverse())).shards, data.shards)
})

test('multiple distinct records for a host suppress that host at the same confidence', () => {
  const ambiguous = 'shared.' + site
  const website = 'https://www.' + site
  const result = buildRor(
    archive([
      record(1, ambiguous, website),
      record(2, ambiguous, website),
      record(3, 'valid.' + site, 'https://' + ambiguous),
      record(1, ambiguous),
    ]),
  )
  assert.equal(result.count, 1)
  assert.equal(lookup(result, site), undefined)
  assert.equal(lookup(result, ambiguous), undefined)
  assert.equal(lookup(result, 'valid.' + site)?.relation, 'domain')
})

test('malformed, ambiguous or unsafe archives cannot replace an existing index', () => {
  const rows = [record(1, site)]
  assert.throws(() => buildRor(new Uint8Array(10)))
  for (const mode of ['bad-utf', 'bad-path', 'duplicate', 'expansion']) {
    assert.throws(() => buildRor(archive(rows, mode)))
  }
  assert.throws(() => buildRor(archive([record(1, site, '', 'withdrawn')])))
})
