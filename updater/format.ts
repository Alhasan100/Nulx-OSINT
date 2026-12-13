// Partition keys use the normalized site or indicator. The row digest also
// includes the type to keep file and certificate lookups separate.
export const intervals = { tweet: 15, cert: 5, feodo: 5, ssl: 60, infoblox: 360, kev: 60 } as const
export type Feed = keyof typeof intervals
export const feeds = Object.keys(intervals) as Feed[]
export type Query = { kind: string; value: string; host?: string; domain?: string }
export type Row = { observed?: string; category?: string; action?: string; origin?: string }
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
  return 's' + group.slice(0, feed === 'feodo' ? 0 : feed === 'cert' ? 2 : 1)
}
