import { strict as assert } from 'node:assert'
import { test } from 'node:test'
import { prepare, sha } from '../updater/import.ts'

// Synthetic records only. No provider or indicator is contacted.
const now = Date.parse('2026-01-10T12:00:00Z')
const base = { date: '2026-01-09 12:00:00', tweet: '100000001', user: 'fixture_author' }
const ip = { ...base, type: 'ip', value: '1.1.1.1', tags: ['#phishing'] }
const url = { ...base, type: 'url', value: 'https://www.iana.org/fixture-a' }
function records(extra: object[]) {
  const values = [
    ip,
    url,
    { ...base, type: 'domain', value: 'iana.org' },
    { ...base, type: 'sha256', value: 'a'.repeat(64) },
    ...extra,
  ]
  const result = prepare('tweet', JSON.stringify(values), now)
  const rows = Object.assign({}, ...result.shards.values())
  return {
    count: result.count,
    row: (type: string, value: string) => rows[sha(type + '\0' + value)],
    serialized: JSON.stringify(rows),
  }
}

test('TweetFeed counts posts per exact indicator and keeps the latest observation', () => {
  const data = records([
    { ...ip, tweet: 'https://twitter.com/another_name/status/100000001?src=hidden', tags: ['#phishing'] },
    {
      ...ip,
      tweet: 'https://x.com/fixture_author/status/100000002',
      date: '2026-01-10 09:30:00',
      tags: ['#APT', '#malware'],
    },
    { ...ip, tweet: 100000002, tags: ['#Malware'] },
    { ...ip, tweet: '100000003', date: '2025-12-29', tags: ['#Spam'] },
  ])
  assert.equal(data.count, 4)
  assert.deepEqual(data.row('ip', ip.value), {
    observed: '2026-01-10T09:30:00Z',
    origin: 'tweet-' + sha('100000002').slice(0, 24),
    category: 'Phishing, Malware, APT',
    reports: 2,
    reportTimes: ["2026-01-09T12:00:00Z","2026-01-10T09:30:00Z"],
  })
  assert.equal(data.row('domain', 'iana.org').reports, 1)
  assert.doesNotMatch(data.serialized, /fixture_author|another_name|https?:|10000000[123]/)
})

test("TweetFeed never transfers a URL's report total to its host or a sibling URL", () => {
  const other = 'https://www.iana.org/fixture-b'
  const { row } = records([
    { ...url, tweet: '200000002' },
    { ...url, value: other },
  ])
  assert.equal(row('url', sha(url.value)).reports, 2)
  assert.equal(row('url', sha(other)).reports, 1)
  assert.equal(row('page', 'www.iana.org').reports, undefined)
})

test('TweetFeed suppresses unverified totals, free text, unknown tags and author information', () => {
  const { row, serialized } = records([
    { ...ip, tweet: 'https://invalid.example/status/123', user: 'fixture_author' },
    { ...ip, tweet: '200000001' },
    {
      ...url,
      date: '2026-01-10 10:00:00',
      tweet: null,
      tags: ['#unknown', 'not phishing', '#Spam/abc', '#Malware<script>', null],
      text: 'private details',
    },
  ])
  assert.equal(row('ip', ip.value).reports, undefined)
  const entry = row('url', sha(url.value))
  assert.equal(entry.reports, undefined)
  assert.equal(entry.origin, undefined)
  assert.equal(entry.category, 'Community report')
  assert.doesNotMatch(serialized, /unknown|<script>|fixture_author|private details|invalid\.example/)
})

test('TweetFeed category summaries fit the public schema without partial labels', () => {
  const tags = [
    'Phishing',
    'Malware',
    'Ransomware',
    'Spam',
    'Scam',
    'Fraud',
    'Botnet',
    'Trojan',
    'Spyware',
    'Adware',
    'Malspam',
    'Infostealer',
    'Keylogger',
    'Backdoor',
    'Smishing',
    'Malvertising',
    'Cryptomining',
    'DDoS',
  ]
  const { row } = records([{ ...ip, tags }])
  const category: string = row('ip', ip.value).category
  assert.ok(category.length <= 120)
  assert.ok(category.split(', ').every((label) => tags.includes(label)))
})
