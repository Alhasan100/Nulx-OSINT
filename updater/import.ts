import { additionalDownloads, prepareAdditional } from './additional.ts'
import { createHash } from 'node:crypto'
import { parse } from './normalize.ts'
import { type StandardFeed, type Query, type Row, type Shard, groupKey, shardId } from './format.ts'

export const downloads: Record<StandardFeed, string> = {
  ...additionalDownloads,
  ipthreat: 'https://lists.ipthreat.net/file/ipthreat-lists/threat/threat-90.txt.gz',
  phishing: 'https://lists.ipthreat.net/file/ipthreat-lists/phishing/phishing-threat-0.txt.gz',
  mirageip: 'https://feeds.offseq.com/mirage-feed/latest/ipv4-7d.txt',
  mirageurl: 'https://feeds.offseq.com/mirage-feed/latest/urls-7d.txt',
  miragehash: 'https://feeds.offseq.com/mirage-feed/latest/hashes-sha256-30d.txt',
  tweet: 'https://api.tweetfeed.live/v1/week',
  cert: 'https://hole.cert.pl/domains/v2/domains.txt',
  feodo: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json',
  ssl: 'https://sslbl.abuse.ch/blacklist/sslblacklist.csv',
  infoblox: 'https://raw.githubusercontent.com/infobloxopen/threat-intelligence/main/indicators/combined.csv',
  kev: 'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
}

export function sha(value: string) {
  return createHash('sha256').update(value).digest('hex')
}

function assert(ok: unknown, detail: string): asserts ok {
  if (!ok) throw Error(detail)
}

function stamp(value: unknown, now: number) {
  assert(
    typeof value === 'string' && /^\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d:\d\d(?:\.\d+)?Z?)?$/.test(value),
    'Unsupported observation date',
  )
  const date = value.length === 10 ? value : value.replace(' ', 'T').replace(/Z?$/, 'Z')
  const ms = Date.parse(date)
  assert(
    Number.isFinite(ms) &&
      ms > 0 &&
      ms < now + 300000 &&
      new Date(ms).toISOString().slice(0, 10) === date.slice(0, 10),
    'Implausible date',
  )
  // Date-only source records must not imply a precise midnight observation.
  return date
}

function text(value: unknown, max: number) {
  assert(
    typeof value === 'string' &&
      value.trim().length &&
      value.length <= max &&
      !value.includes('\0') &&
      !/[\u202a-\u202e\u2066-\u2069]/.test(value),
    'Invalid text field',
  )
  return value.trim()
}

function json(body: string) {
  try {
    return JSON.parse(body)
  } catch {
    throw Error('Invalid JSON')
  }
}

// Only complete, generic labels published as tags can reach a public summary.
const categories = [
  'Phishing', 'Malware', 'Ransomware', 'Spam', 'Scam', 'Fraud', 'Botnet', 'Trojan', 'Spyware', 'Adware',
  'Malspam', 'Infostealer', 'Keylogger', 'Backdoor', 'Smishing', 'Malvertising', 'Cryptomining', 'DDoS', 'APT', 'C2',
]
function communityCategory(tags: unknown) {
  const values = new Set<string>()
  if (Array.isArray(tags)) {
    for (const tag of tags)
      if (typeof tag === 'string' && /^#?[a-z0-9]{2,20}$/i.test(tag))
        values.add(tag.replace(/^#/, '').toLowerCase())
  }
  let label = ''
  for (const category of categories) {
    if (!values.has(category.toLowerCase())) continue
    const next = label ? label + ', ' + category : category
    if (next.length > 120) break
    label = next
  }
  return label || 'Community report'
}

function postOrigin(tweet: unknown) {
  const value = typeof tweet === 'string' || Number.isSafeInteger(tweet) ? String(tweet) : ''
  const id = /^[1-9]\d{0,19}$/.test(value) ? value :
    /^https?:\/\/(?:(?:www|mobile)\.)?(?:twitter|x)\.com\/(?:\w{1,30}|i\/web)\/status\/([1-9]\d{0,19})\/?(?:[?#]\S*)?$/i.exec(value)?.[1]
  return id ? 'tweet-' + sha(id).slice(0, 24) : undefined
}

export function prepare(id: StandardFeed, body: string, now: number) {
  const origins = new Map<string, Map<string,string> | null>()
  const shards = new Map<string, Shard>()
  const kinds = new Set<string>()
  const samples = new Map<string, Query>()
  let count = 0,
    excluded = 0,
    updated: string | undefined
  const insert = (item: Query, row: Row | 1, page = false) => {
    if (!page && !samples.has(item.kind)) {
      samples.set(item.kind, { kind: item.kind, value: item.value, domain: item.domain, host: item.host })
    }
    const partition = shardId(id, sha(groupKey(item)))
    const shard = shards.get(partition) ?? {}
    shards.set(partition, shard)
    const key = sha(item.kind + '\0' + item.value)
    const prior = shard[key]
    if (!prior && !page) count++
    if (id === 'tweet' && row !== 1) {
      const current = Date.parse(row.observed ?? '')
      const previous = prior && prior !== 1 ? prior : undefined
      const before = Date.parse(previous?.observed ?? '')
      const latest = previous && before > current ? previous : row
      const since = now - 7 * 86400000
      if (page || current < since) {
        shard[key] = latest
        return
      }
      // A missing post ID makes the distinct total unknowable. Never substitute a username or date.
      if (!origins.has(key)) origins.set(key, new Map());
      const times = origins.get(key);
      if (!row.origin || !row.observed) origins.set(key, null);
      else if (times && (times.get(row.origin) ?? "") < row.observed) times.set(row.origin,row.observed);
      const reports = origins.get(key)?.size;
      const labels = before >= since ? [previous?.category, row.category] : [row.category]
      shard[key] = {
        observed: latest.observed, origin: latest.origin,
        category: communityCategory(labels.flatMap((label) => label?.split(', ') ?? [])),
        ...(reports ? { reports } : {}),
      }
      return
    }
    // Keep only the newest report for a repeated indicator, never sum scores.
    if (!prior || (row !== 1 && prior !== 1 && (row.observed ?? '') > (prior.observed ?? '')))
      shard[key] = row
  }
  const add = (kind: string, input: unknown, row: Row | 1) => {
    const value = text(input, 8192)
    let parsed: ReturnType<typeof parse>
    try {
      parsed = parse(value, kind)
    } catch {
      excluded++
      return
    }
    if (parsed.kind !== kind || parsed.local || !parsed.value) {
      excluded++
      return
    }
    kinds.add(kind)
    if (kind === 'url') {
      assert(parsed.host, 'Missing URL host')
      insert({ ...parsed, value: sha(parsed.value) }, row)
      insert({ kind: 'page', value: parsed.host, domain: parsed.domain }, row, true)
    } else insert(parsed, row)
  }
  const lines = () => body.trim().split(/\r?\n/)
  if (id === 'ipthreat' || id === 'phishing') {
    const records = lines()
    const header =
      id === 'ipthreat'
        ? '# Format: IP # ThreatLevel ThreatLevelTimestamp CountryCode'
        : '# Format: Url # Id Count ThreatLevel CreatedAt UpdatedAt'
    assert(records.shift() === header && records.length <= 300000, 'Invalid IPThreat list')
    for (const line of records) {
      const position = line.lastIndexOf(' # ')
      assert(
        position > 0 && position <= 8192 && position === line.indexOf(' # '),
        'Invalid IPThreat separator',
      )
      const value = line.slice(0, position)
      const fields = line.slice(position + 3).split(/\s+/)
      const level = fields[id === 'phishing' ? 2 : 0]
      assert(/^\d{1,3}$/.test(level) && Number(level) <= 100, 'Invalid community level')
      const label = 'Community threat level ' + Number(level) + '/100'
      if (id === 'ipthreat') {
        assert(
          fields.length === 3 && Number(level) >= 90 && /^(?:[a-z]{2}|[?-])$/i.test(fields[2]),
          'Invalid community IP record',
        )
        // The supplier can emit future level timestamps. Validate their
        // shape, but never treat these as observation or update times.
        assert(
          /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(fields[1]) && Number.isFinite(Date.parse(fields[1])),
          'Invalid community level timestamp',
        )
        if (value.includes('-') || value.includes('/')) {
          excluded++
          continue
        }
        add('ip', value, { category: label })
      } else {
        assert(
          fields.length === 5 &&
            /^\d+$/.test(fields[0]) &&
            /^\d+$/.test(fields[1]) &&
            /^https?:\/\//i.test(value),
          'Invalid community URL record',
        )
        const reports = Number(fields[1])
        assert(Number.isSafeInteger(reports) && reports > 0 && reports <= 10_000_000, 'Invalid report count')
        const created = stamp(fields[3], now)
        const updatedAt = stamp(fields[4], now)
        assert(
          Date.parse(created) <= Date.parse(updatedAt) && Date.parse(updatedAt) <= now,
          'Invalid report chronology',
        )
        add('url', value, {
          observed: updatedAt,
          category: 'Report updated · ' + updatedAt + ' · ' + label,
          reports,
        })
      }
    }
  } else if (id === 'aprensec' || id === 'workip' || id === 'workdomain' || id === 'workhash') {
    updated = prepareAdditional(id, body, now, add)
  } else if (id === 'mirageip' || id === 'mirageurl' || id === 'miragehash') {
    // The publisher explicitly defines a zero-byte file as an empty list.
    // A blank line, error page or unparseable file cannot withdraw records.
    if (body.length === 0 && id !== 'mirageip') return { shards, updated, count, excluded, samples }
    const records = body.replace(/\r?\n$/, '').split(/\r?\n/)
    assert(records.length <= 300000, 'Oversized Mirage list')
    for (const value of records) {
      assert(value.length > 0 && !/\s/.test(value), 'Invalid Mirage delimiter')
      if (id === 'mirageip') {
        assert(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value), 'Expected a single IPv4 address')
        add('ip', value, 1)
      } else if (id === 'miragehash') {
        assert(/^[a-f\d]{64}$/i.test(value), 'Expected a SHA-256 digest')
        add('hash', value, 1)
      } else {
        assert(/^https?:\/\/[^/]/i.test(value), 'Expected an HTTP or HTTPS URL')
        add('url', value, 1)
      }
    }
  } else if (id === 'cert') {
    const domains = lines()
    assert(domains.length >= 1000 && domains.length <= 400000, 'Unexpected Warning List size')
    for (const domain of domains) {
      assert(domain.includes('.') && !/[\s/,;<>]/.test(domain), 'Invalid Warning List delimiter')
      add('domain', domain, 1)
    }
  } else if (id === 'feodo') {
    const list = json(body)
    assert(Array.isArray(list) && list.length <= 5000, 'Invalid Feodo snapshot')
    for (const item of list) {
      const observed = stamp(item.last_online ?? item.first_seen, now)
      add('ip', item.ip_address, { observed, category: 'Botnet' })
    }
  } else if (id === 'ssl') {
    const date = body.match(/# Last updated: (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC/)
    assert(date && body.includes('SHA1 Fingerprints'), 'Missing certificate header')
    updated = stamp(date[1], now)
    for (const line of lines()) {
      if (line.startsWith('#')) continue
      const fields = line.split(',')
      assert(fields.length === 3 && /^[0-9a-f]{40}$/i.test(fields[1]), 'Invalid certificate row')
      add('certificate', fields[1], { observed: stamp(fields[0], now), category: 'Listed certificate' })
    }
  } else if (id === 'tweet') {
    const list = json(body)
    assert(Array.isArray(list) && list.length > 0 && list.length <= 10000, 'Invalid TweetFeed window')
    for (const item of list) {
      assert(['url', 'ip', 'domain', 'sha256', 'md5'].includes(item.type), 'Unknown community report type')
      const observed = stamp(item.date, now)
      const kind = item.type === 'sha256' || item.type === 'md5' ? 'hash' : item.type
      if (kind === 'hash')
        assert(item.value?.length === (item.type === 'md5' ? 32 : 64), 'Hash algorithm mismatch')
      add(kind, item.value, { observed, origin: postOrigin(item.tweet), category: communityCategory(item.tags) })
    }
    assert(kinds.size === 4, 'Missing expected community indicator types')
  } else if (id === 'infoblox') {
    const records = lines()
    assert(records.shift() === 'type,indicator,classification,detected_date', 'Invalid Infoblox header')
    for (const line of records) {
      const [kind, value, category, detected, ...extra] = line.split(',')
      assert(extra.length === 0 && ['ip', 'domain'].includes(kind), 'Unexpected Infoblox record')
      add(kind, value, { observed: stamp(detected, now), category: text(category, 120) })
    }
  } else if (id === 'kev') {
    const catalog = json(body)
    updated = stamp(catalog.dateReleased, now)
    assert(
      Array.isArray(catalog.vulnerabilities) &&
        catalog.count === catalog.vulnerabilities.length &&
        catalog.count > 0,
      'Invalid KEV count',
    )
    for (const item of catalog.vulnerabilities) {
      const action = text(item.requiredAction, 1500).replace(/https?:\/\/\S+/g, '[see CISA catalog]')
      add('cve', item.cveID, { observed: stamp(item.dateAdded, now), action, category: 'KEV catalog entry' })
    }
    assert(count === catalog.count, 'Duplicate or malformed CVE')
  }
  assert(count > 0 || (id === 'feodo' && excluded === 0), 'No usable rows')
  assert(
    excluded <= (id === 'tweet' || id === 'mirageurl' || id === 'phishing' ? count : count / 10),
    'Too many out-of-scope rows',
  )
  if (origins.size) for (const shard of shards.values()) for (const [key, row] of Object.entries(shard)) {
    const times = origins.get(key);
    if(row!==1 && times?.size) row.reportTimes = [...times.values()].sort().slice(-30);
  }
  return { shards, updated, count, excluded, samples }
}
