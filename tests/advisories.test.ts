import { strict as assert } from 'node:assert'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

// Only the synthetic archive is written to the temporary directory.
const script = String.raw`
import io, json, os, subprocess, sys, tempfile, zipfile
members, mode, layers = json.loads(sys.stdin.buffer.read())
def archive(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as z:
        for path, data in entries:
            if data == 'bad-utf': data = b'\xff'
            if data == 'expansion': data = b'0' * 1048576
            if data == 'symlink':
                path = zipfile.ZipInfo(path)
                path.external_attr = 0o120777 << 16
            z.writestr(path, data if isinstance(data, bytes) else json.dumps(data))
    return buffer.getvalue()
payload = archive(members)
for _ in range(layers):
    payload = archive([('cves.zip', payload)])
with tempfile.TemporaryDirectory() as directory:
    filename = os.path.join(directory, 'release.zip')
    with open(filename, 'xb') as f:
        f.write(payload)
    result = subprocess.run([sys.executable, '-I', '-S', '-B', sys.argv[1], filename, mode])
    sys.exit(result.returncode)
`
const normalizer = fileURLToPath(new URL('../updater/advisories.py', import.meta.url))
type Member = [string, unknown]
function run(entries: Member[], mode = 'delta', layers = 0, invalid = false) {
  const result = spawnSync(
    process.platform === 'win32' ? 'python' : 'python3',
    ['-I', '-S', '-B', '-c', script, normalizer],
    {
      input: JSON.stringify([entries, mode, layers]),
      encoding: 'utf8',
      timeout: 15_000,
      windowsHide: true,
    },
  )
  assert.equal(result.status, invalid ? 1 : 0)
  assert.ok(!result.stderr.includes('untrusted'))
  if (invalid) return []
  assert.equal(result.stderr, '')
  assert.ok(!result.stdout.includes('untrusted'))
  return result.stdout
    .split('\n')
    .filter(Boolean)
    .map((line) => {
      assert.ok(Buffer.byteLength(line) < 8192)
      return JSON.parse(line)
    })
}

const id = 'CVE-2099-9000'
const delta = 'deltaCves/' + id + '.json'
const baseline = 'cves/2099/9xxx/' + id + '.json'
const cisa = { shortName: 'CISA-ADP', orgId: '134c704f-9b21-4f2e-91b3-4a467353bcc0' }
function assessment(status: string, identifier = id, providerMetadata = cisa) {
  return {
    providerMetadata,
    metrics: [
      {
        other: {
          type: 'ssvc',
          content: {
            id: identifier,
            timestamp: '2099-05-04T19:21:05.001Z',
            options: [{ Exploitation: status }, { Technology: 'untrusted' }],
          },
        },
      },
    ],
  }
}
function record(cna: object = {}, adp: object[] = [], metadata: object = {}) {
  return {
    dataType: 'CVE_RECORD',
    dataVersion: '5.1.1',
    cveMetadata: { cveId: id, state: 'PUBLISHED', ...metadata },
    containers: { cna: { descriptions: [{ value: 'untrusted' }], ...cna }, adp },
  }
}
const sampleProduct = { vendor: 'Équipe', product: 'Example app' }
function bulletin(url: string, tags = ['vendor-advisory']) {
  return { url, tags }
}

test('baseline and delta expose the same limited, structured patch context', () => {
  const update = 'https://msrc.microsoft.com/update-guide/vulnerability/' + id
  const item = record(
    {
      affected: [
        {
          ...sampleProduct,
          versions: [
            { status: 'affected', version: '1.0', lessThan: '1.3' },
            { status: 'affected', version: '1.5', lessThanOrEqual: '1.6' },
            { status: 'unaffected', version: '1.7' },
            {
              status: 'affected',
              version: '2.0',
              lessThan: '*',
              changes: [{ status: 'unaffected', at: '2.1' }],
            },
            { status: 'unknown', version: '3.0' },
          ],
        },
      ],
      metrics: [
        { cvssV3_1: { baseScore: 9.1, version: '3.1' } },
        { cvssV4_0: { baseScore: 7.8, version: '4.0', vectorString: 'untrusted' } },
      ],
      references: [bulletin(update)],
      problemTypes: [{ descriptions: [{ cweId: 'CWE-123', description: 'untrusted' }] }],
      solutions: [{ value: 'untrusted' }],
    },
    [assessment('active')],
    { datePublished: '2099-05-01', dateUpdated: '2099-05-03T15:52:43Z', assignerShortName: 'Example' },
  )
  const expected = [
    {
      id,
      state: 'PUBLISHED',
      published: '2099-05-01',
      updated: '2099-05-03',
      assigner: 'Example',
      products: [
        {
          ...sampleProduct,
          affected: ['1.0 to before 1.3', '1.5 through 1.6', '2.0 to before 2.1'],
          fixed: ['2.1'],
        },
      ],
      severity: { score: 7.8, version: '4.0' },
      weakness: 'CWE-123',
      advisories: [update],
      ssvc: { status: 'active', date: '2099-05-04' },
    },
  ]
  assert.deepEqual(run([[delta, item]]), expected)
  assert.deepEqual(run([[baseline, item]], 'cve', 1), expected)
  assert.deepEqual(run([[baseline, item]], 'cve'), expected)
})

test('a rejected record suppresses old product, severity, reference and assessment fields', () => {
  const rejected = record(
    {
      affected: [sampleProduct],
      metrics: [{ cvssV4_0: { baseScore: 9, version: '4.0' } }],
      references: [bulletin('https://support.apple.com/en-us/123456')],
    },
    [assessment('active')],
    {
      state: 'REJECTED',
      datePublished: '2099-02-29',
      dateUpdated: '2099-05-03T10:36:20+00:00',
      assignerShortName: '<untrusted>',
    },
  )
  assert.deepEqual(run([[delta, rejected]]), [{ id, state: 'REJECTED', updated: '2099-05-03' }])
})

test('standalone unaffected versions and range boundaries never imply a fix', () => {
  const product = {
    ...sampleProduct,
    versions: [
      { status: 'affected', version: '*', lessThan: '4.0' },
      { status: 'unaffected', version: '4.0' },
      { status: 'affected', version: '1.0', lessThan: '2.0', lessThanOrEqual: '2.1' },
      { status: 'affected', version: '1.5', changes: [{ status: 'unaffected', at: '1.0' }] },
      {
        status: 'affected',
        version: '9.0',
        changes: [
          { status: 'unaffected', at: '10.0' },
          { status: 'affected', at: '11.0' },
        ],
      },
      { status: 'affected', version: '1.5 untrusted text' },
    ],
  }
  const item = record({
    affected: [
      product,
      product,
      { ...sampleProduct, product: '<untrusted>' },
      { ...sampleProduct, vendor: 'n/a' },
    ],
    metrics: [{ cvssV4_0: { version: '4.0', baseScore: 11 } }],
    problemTypes: [{ descriptions: [{ cweId: 'CWE-123 untrusted' }] }],
  })
  assert.deepEqual(run([[delta, item]]), [
    { id, state: 'PUBLISHED', products: [{ ...sampleProduct, affected: ['Before 4.0'] }] },
  ])
})

test('products and versions are deduplicated and bounded', () => {
  const affected = Array.from({ length: 8 }, (_, i) => ({
    ...sampleProduct,
    product: 'Sample ' + i,
    versions: Array.from({ length: 10 }, (_, j) => ({ status: 'affected', version: String(j) })),
  }))
  const [result] = run([[delta, record({ affected })]])
  assert.equal(result.products.length, 5)
  for (const product of result.products) assert.deepEqual(product.affected, ['0', '1', '2', '3', '4'])
})

test('only tagged HTTPS vendor bulletins with explicit path forms survive', () => {
  const apple = 'https://support.apple.com/en-us/123456'
  const mozilla = 'https://www.mozilla.org/en-US/security/advisories/mfsa2099-01/'
  const references = [
    bulletin(apple, ['patch', 'exploit']),
    bulletin(apple, []),
    bulletin(apple, ['release-notes']),
    bulletin(apple + '?redirect=untrusted'),
    bulletin('https://github.com/untrusted'),
    bulletin('https://support.apple.com.invalid/en-us/123456'),
    bulletin('https://support.apple.com@untrusted.invalid/en-us/123456'),
    bulletin('https://access.redhat.com/security/cve/CVE-2099-9001'),
    bulletin('https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-poc-123'),
    bulletin(mozilla),
    bulletin(mozilla.slice(0, -1)),
    bulletin(apple, ['patch']),
    bulletin('https://ubuntu.com/security/notices/USN-1111-1'),
  ]
  assert.deepEqual(run([[delta, record({ references })]]), [
    { id, state: 'PUBLISHED', advisories: [mozilla, apple] },
  ])
})

test('SSVC accepts only the official CISA ADP, matching record and known statuses', () => {
  const assessments = [
    assessment('active', id, { ...cisa, orgId: 'other' }),
    assessment('poc', 'CVE-2099-9090'),
    assessment('untrusted'),
  ]
  assert.deepEqual(run([[delta, record({}, assessments)]]), [{ id, state: 'PUBLISHED' }])
  for (const status of ['none', 'poc']) {
    const [item] = run([[delta, record({}, [assessment(status)])]])
    assert.deepEqual(item.ssvc, { status, date: '2099-05-04' })
  }
})

test('invalid or ambiguous archives and schemas fail closed', () => {
  const item = record()
  for (const path of [
    '../' + delta,
    '/' + delta,
    delta + '.txt',
    delta.toLowerCase(),
    delta.replace('9000', '9001'),
    delta.replace('9000', '000'),
  ]) {
    run([[path, item]], 'delta', 0, true)
  }
  for (const invalid of [
    'expansion',
    'bad-utf',
    'symlink',
    record({}, [], { state: 'RESERVED' }),
    { ...item, dataVersion: '4.0' },
  ]) {
    run([[delta, invalid]], 'delta', 0, true)
  }
  run(
    [
      [delta, item],
      [delta, item],
    ],
    'delta',
    0,
    true,
  )
  run([[baseline, item]], 'cve', 2, true)
  run([[delta, item]], 'delta', 1, true)
  run([], 'cve', 0, true)
})
