import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { test } from "node:test";
import { buildNetwork } from "../updater/network.ts";

const v4 = "192.0.2.0\t192.0.2.15\t64496\tSE\tSample Network";
const v6 = "2001:db8::\t2001:db8::ffff\t64497\tUnknown\tDocumentation AS";
function pack(...rows: string[]) {
  return gzipSync(rows.join("\n") + "\n");
}

test("combined network feed keeps exact bounds and excludes unannounced ranges", () => {
  const result = buildNetwork(pack(v4, "192.0.2.16\t192.0.2.255\t0\tNone\tNot routed", v6));
  assert.equal(result.count, 2);
  assert.equal(result.excluded, 1);
  assert.equal(result.uploads.size, 2);
  for (const [key, hash] of Object.entries(result.shards)) {
    const payload = result.uploads.get(hash);
    assert.ok(payload);
    assert.equal(createHash("sha256").update(payload).digest("hex"), hash);
    const [row] = JSON.parse(payload);
    assert.equal(key.slice(2), row[0]);
    if (key.startsWith("n4")) assert.deepEqual(row, ["c0000200", "c000020f", 64496, "SE", "Sample Network"]);
    else
      assert.deepEqual(row, [
        "20010db8000000000000000000000000",
        "20010db800000000000000000000ffff",
        64497,
        "",
        "Documentation AS",
      ]);
  }
});

test("combined network feed rejects corruption and inconsistent rows", () => {
  const truncated = pack(v4, v6).subarray(0, -6);
  assert.throws(() => buildNetwork(truncated));
  for (const rows of [[v4], [v6], [v4, v4, v6], [v4, "", v6], [v4, v6, "truncated"]])
    assert.throws(() => buildNetwork(pack(...rows)));
  for (const changed of [
    v4.replace("64496", "4294967296"),
    v4.replace("64496", "1.5"),
    v4.replace("SE", "123"),
    v4.replace("192.0.2.15", "2001:db8::"),
    v4.replace("192.0.2.0", "192.0.2.16"),
    v4.replace("192.0.2.15", "192.0.2.256"),
    v4.replace("Sample Network", " "),
    v4.replace("64496", "0"),
    v4.replace("SE", "None"),
  ])
    assert.throws(() => buildNetwork(pack(changed, v6)));
});

test("network shard bounds apply to both UTF-8 bytes and row counts", () => {
  const rows = Array.from({ length: 3001 }, (_, i) => {
    const value = "2001:db8::" + i.toString(16);
    return [value, value, 64497, "SE", "日".repeat(90)].join("\t");
  });
  const result = buildNetwork(pack(v4, ...rows));
  assert.equal(result.count, 3002);
  assert.ok(result.uploads.size >= 4);
  for (const payload of result.uploads.values()) {
    assert.ok(Buffer.byteLength(payload) <= 512 * 1024);
    assert.ok(JSON.parse(payload).length <= 2800);
  }
});
