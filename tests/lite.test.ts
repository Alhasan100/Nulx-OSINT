import { strict as assert } from 'node:assert'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import { buildLite } from '../updater/lite.ts'

const columns = 'network,country,country_code,continent,continent_code,asn,as_name,as_domain'
const v4 = '192.0.2.0/31,Example,GB,Europe,EU,AS64496,"École, Example",example.org'
const v6 = '2001:db8::/127,Example,FR,Europe,EU,AS64497,Example network,example.org'
function csv(...rows: string[]) {
  return Buffer.from([columns, ...rows].join('\r\n') + '\r\n')
}

function lookup(data: ReturnType<typeof buildLite>, key: string) {
  const family = key.slice(0, 2)
  const partition = Object.keys(data.shards)
    .filter((k) => k.startsWith(family) && k <= key)
    .sort()
    .at(-1)
  if (!partition) return
  const encoded = data.uploads.get(data.shards[partition])
  assert.ok(encoded)
  assert.ok(Buffer.byteLength(encoded) < 500000)
  assert.equal(createHash('sha256').update(encoded).digest('hex'), data.shards[partition])
  const { v, labels, data: bytes } = JSON.parse(encoded)
  const binary = Buffer.from(bytes, 'base64')
  const size = v === 4 ? 4 : 16
  assert.equal(binary.length % (size + 2), 0)
  assert.equal(partition, 'n' + v + binary.subarray(0, size).toString('hex'))
  for (let offset = binary.length - size - 2; offset >= 0; offset -= size + 2) {
    if (binary.subarray(offset, offset + size).toString('hex') > key.slice(2)) continue
    const index = binary.readUInt16BE(offset + size)
    if (index !== 0xffff) return labels[index]
    return
  }
}

test('Lite merges adjacent identical assignments, preserves country-only rows and terminates both families', () => {
  const data = buildLite(
    csv(
      v4,
      v4.replace('.0/31', '.2/31'),
      '192.0.2.6,Example,US,America,NA,,,',
      v6,
      v6.replace('::/127', '::3'),
    ),
  )
  assert.equal(data.count, 4)
  assert.equal(lookup(data, 'n4c00001ff'), undefined)
  assert.deepEqual(lookup(data, 'n4c0000203'), ['GB', 64496, 'École, Example'])
  assert.equal(lookup(data, 'n4c0000204'), undefined)
  assert.deepEqual(lookup(data, 'n4c0000206'), ['US', 0, ''])
  assert.equal(lookup(data, 'n4c0000207'), undefined)
  const key = 'n620010db8' + '0'.repeat(23)
  assert.deepEqual(lookup(data, key + '1'), ['FR', 64497, 'Example network'])
  assert.equal(lookup(data, key + '2'), undefined)
  assert.deepEqual(lookup(data, key + '3'), ['FR', 64497, 'Example network'])
  assert.equal(lookup(data, key + '4'), undefined)
  assert.equal(
    [...data.uploads.values()].some((body) => body.includes('example.org')),
    false,
  )
})

test('a gap that precedes a new shard cannot inherit its previous operator', () => {
  const rows = Array.from(
    { length: 5000 },
    (_, i) =>
      '2001:db8:' +
      i.toString(16) +
      '::/64,Example,FR,Europe,EU,AS64497,Sample network ' +
      i +
      ' ' +
      'a'.repeat(80) +
      ',example.org',
  )
  const data = buildLite(csv(v4, ...rows))
  const keys = Object.keys(data.shards)
    .filter((k) => k.startsWith('n6'))
    .sort()
  assert.ok(keys.length > 1)
  const boundary = keys[1]
  const before = 'n6' + (BigInt('0x' + boundary.slice(2)) - 1n).toString(16).padStart(32, '0')
  assert.equal(lookup(data, before), undefined)
  assert.ok(lookup(data, boundary))
})

test('wrong headers, malformed fields, partial files and overlapping networks fail closed', () => {
  for (const bad of [
    csv(v4),
    csv(v4, v4, v6),
    csv(v4.replace('AS64496', 'AS4294967296'), v6),
    csv(v4.replace('GB', '??'), v6),
    csv(v4.replace('/31', '/45'), v6),
    csv(v4.replace('.0/31', '.1/31'), v6),
    csv(v4, v6.replace('/127', '/129')),
    Buffer.concat([csv(v4, v6), Buffer.from([255])]),
    Buffer.from(columns.replace('network', 'host') + '\n' + v4 + '\n' + v6),
  ])
    assert.throws(() => buildLite(bad))
})
