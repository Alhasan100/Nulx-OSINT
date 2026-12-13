// Partition keys use the normalized site or indicator. The row digest also
// includes the type to keep file and certificate lookups separate.
export const intervals = {
  tweet: 15,
  cert: 5,
  feodo: 5,
  ssl: 60,
  infoblox: 360,
  kev: 60,
  network: 1440,
  ror: 1440,
  mirageip: 1440,
  mirageurl: 1440,
  miragehash: 1440,
  aprensec: 1440,
  workip: 1440,
  workdomain: 1440,
  workhash: 1440,
  ipthreat: 60,
  phishing: 60,
  rdap: 1440,
  lite: 360,
  cve: 60,
  nvd: 1440,
} as const
export type Feed = keyof typeof intervals
export type StandardFeed = Exclude<Feed, 'network' | 'ror' | 'lite' | 'rdap' | 'cve' | 'nvd'>
export const feeds = Object.keys(intervals) as Feed[]
export function shouldRefresh(id: Feed, now: number) {
  return id !== 'ssl' || now < Date.UTC(2027, 1, 2)
}
export function allowsLargeDrop(id: Feed) {
  return id === 'feodo' || id === 'mirageurl' || id === 'miragehash'
}
export type Query = { kind: string; value: string; host?: string; domain?: string }
export type Row = { observed?: string; category?: string; action?: string; origin?: string; reportTimes?: string[]; reports?: number }
export type Shard = Record<string, Row | 1>
export interface Snapshot {
  version: string
  groupedPages?: boolean
  fetched: string
  updated?: string
  etag?: string
  modified?: string
  count: number
  excluded: number
  shards: Record<string, string>
}
export type Index = Partial<Record<Feed, Snapshot>>
export function groupKey(q: Query) {
  if (['url', 'domain', 'page'].includes(q.kind)) return q.domain || q.host || q.value
  return q.value
}
export function shardId(feed: Feed, group: string) {
  return 's' + group.slice(0, feed === 'feodo' ? 0 : feed === 'cert' || feed === 'ror' ? 2 : feed === 'network' ? 3 : 1)
}
