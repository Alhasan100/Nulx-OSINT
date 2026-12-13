import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { feeds, type Feed, type Index, type Snapshot } from '../updater/format.ts'
import { downloads, prepare, sha } from '../updater/import.ts'
import { parse } from '../updater/normalize.ts'
import { identity, refresh, type Requester } from '../updater/refresh.ts'

// All calls in this file terminate in a mock. No provider, GitHub service
// or publisher is contacted during tests.
const service = 'https://osint.nulxlinux.com/api/feeds'
const old = '2025-01-01T00:00:00.000Z'
const before: Snapshot = {
  version: sha('old'),
  shards: {},
  count: 1,
  excluded: 0,
  fetched: old,
  updated: old,
  etag: '"old"',
}
function attempts(...enabled: Feed[]) {
  return Object.fromEntries(
    feeds.filter((id) => !enabled.includes(id)).map((id) => [id, Date.now() + 3600000]),
  )
}
const token = async () => 'mock-only'
const ack = () => Response.json({ ok: true })

test('runner identity requests the publisher audience without following redirects', async () => {
  const mock: Requester = async (url, init) => {
    assert.equal(new URL(url).searchParams.get('audience'), 'https://osint.nulxlinux.com/feeds')
    assert.equal(init.redirect, 'error')
    return Response.json({ value: 'offline.mock.token' })
  }
  const env = {
    ACTIONS_ID_TOKEN_REQUEST_URL: 'https://test.actions.githubusercontent.com/job?id=1',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'test',
  }
  assert.equal(await identity(mock, env), 'offline.mock.token')
  await assert.rejects(identity(mock, { ...env, ACTIONS_ID_TOKEN_REQUEST_URL: 'https://example.com/' }))
})

test('reserved addresses and sensitive links are excluded. Explicit checks preserve URL semantics', () => {
  assert.ok(parse('192.0.2.10', 'ip').local)
  assert.ok(parse('2001:db8::1', 'ip').local)
  assert.ok(parse('https://example.com/reset?token=sample', 'url').local)
  assert.equal(
    parse('hxxps://bücher[.]example/A?a=2&b=3#part', 'url').value,
    'https://xn--bcher-kva.example/A?a=2&b=3#part',
  )
  assert.throws(() => prepare('cert', '<html>', Date.now()))
  assert.throws(() => prepare('tweet', '[]', Date.now()))
})

test('conditional revalidation and publisher quota never trigger an upload', async () => {
  const calls: string[] = []
  const result = await refresh(async (url, init) => {
    assert.equal(init.redirect, 'error')
    const headers = new Headers(init.headers)
    if (url === downloads.tweet) {
      assert.equal(headers.has('Authorization'), false)
      assert.equal(headers.get('if-none-match'), before.etag)
      calls.push('get-provider')
      return new Response(null, { status: 304 })
    }
    assert.equal(url, service)
    assert.equal(headers.get('authorization'), 'Bearer mock-only')
    if (init.method === 'GET')
      return Response.json({ index: { tweet: before }, attempts: attempts('tweet', 'cert') })
    const op = JSON.parse(String(init.body))
    calls.push(op.op)
    if (op.id === 'cert') return new Response(null, { status: 429 })
    if (op.op === 'activate') {
      assert.equal(op.previous, before.version)
      assert.equal(op.snapshot.version, before.version)
      assert.equal(op.snapshot.updated, before.updated)
      assert.ok(Date.parse(op.snapshot.fetched) > Date.parse(old))
    }
    return ack()
  }, token)
  assert.equal(result.tweet, 'revalidated')
  assert.equal(result.cert, 'deferred')
  assert.deepEqual(calls, ['reserve', 'get-provider', 'activate', 'reserve'])
})

test('only changed hashes are sent, with at most five concurrent uploads, before activation', async () => {
  const rows = Array.from({ length: 1050 }, (_, i) => 'unit-' + i + '-mock.org')
  const feed = rows.join('\n')
  const { shards } = prepare('cert', feed, Date.now())
  const known = Object.fromEntries([...shards].slice(12).map(([id, rows]) => [id, sha(JSON.stringify(rows))]))
  const index: Index = { cert: { ...before, shards: known } }
  let pending = 0,
    high = 0,
    uploads = 0,
    activated = false
  const result = await refresh(async (url, init) => {
    if (url === downloads.cert) return new Response(feed)
    assert.equal(url, service)
    if (init.method === 'GET') return Response.json({ index, attempts: attempts('cert') })
    const op = JSON.parse(String(init.body))
    if (op.op === 'put') {
      assert.equal(sha(op.body), op.hash)
      assert.ok(!op.body.includes('mock.org'))
      assert.ok(!Object.values(known).includes(op.hash))
      pending++
      high = Math.max(high, pending)
      await new Promise((resolve) => setTimeout(resolve, 2))
      pending--
      uploads++
    }
    if (op.op === 'activate') {
      assert.equal(op.previous, before.version)
      assert.equal(op.snapshot.count, rows.length)
      assert.equal(op.snapshot.version, sha(feed))
      assert.equal(uploads, 12)
      assert.equal(pending, 0)
      activated = true
    }
    return ack()
  }, token)
  assert.equal(result.cert, 'activated')
  assert.equal(high, 5)
  assert.ok(activated)
})

test('failed uploads and malformed imports do not replace the feed or halt independent refreshes', async () => {
  const activated: string[] = []
  const result = await refresh(async (url, init) => {
    if (url === downloads.tweet) return new Response('bad response')
    if (url === downloads.ssl)
      return new Response(
        '# SHA1 Fingerprints\n# Last updated: 2025-01-01 10:00:00 UTC\n2025-01-01 09:00:00,' +
          'a'.repeat(40) +
          ',test',
      )
    if (url === downloads.feodo) return Response.json([])
    if (url === downloads.kev)
      return Response.json({
        count: 1,
        dateReleased: old,
        vulnerabilities: [
          { cveID: 'CVE-2025-12345', dateAdded: '2025-01-01', requiredAction: 'Review the advisory.' },
        ],
      })
    assert.equal(url, service)
    if (init.method === 'GET')
      return Response.json({ index: {}, attempts: attempts('tweet', 'ssl', 'feodo', 'kev') })
    const op = JSON.parse(String(init.body))
    if (op.op === 'put' && op.body.includes('Listed certificate')) return new Response(null, { status: 503 })
    if (op.op === 'activate') {
      assert.equal(op.previous, null)
      activated.push(op.id)
    }
    return ack()
  }, token)
  assert.equal(result.ssl, 'failed')
  assert.equal(result.tweet, 'failed')
  assert.deepEqual(activated, ['feodo', 'kev'])
})

test('a prior retrieval still within the source interval is skipped even without a reservation', async () => {
  let calls = 0
  const result = await refresh(async () => {
    calls++
    return Response.json({
      index: { tweet: { ...before, fetched: new Date().toISOString() } },
      attempts: attempts('tweet'),
    })
  }, token)
  assert.equal(calls, 1)
  assert.equal(result.tweet, 'deferred')
})
