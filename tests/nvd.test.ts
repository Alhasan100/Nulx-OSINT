import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { mkdtemp, rm, rmdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { gunzipSync, gzipSync } from "node:zlib";
import { buildNvd, fetchNvd } from "../updater/nvd.ts";
import type { Requester } from "../updater/refresh.ts";

// A constrained calendar keeps these synthetic tests offline and limited to one or two years.
const now = Date.parse("2002-12-31T12:00:00Z");
const base = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-";
const sha = (data: string) => createHash("sha256").update(data).digest("hex");
const cna = "fixture-authority";
const nvd = "nvd@nist.gov";
function metric(source: string, version: string, baseScore: number) {
  return {
    source,
    type: source === nvd ? "Primary" : "Secondary",
    cvssData: { version, baseScore, ignored: "disallowed field" },
  };
}
const row = {
  id: "CVE-1999-999999",
  lastModified: "2002-12-10T12:45:00.001",
  sourceIdentifier: cna,
  vulnStatus: "Analyzed",
  metrics: {
    cvssMetricV40: [metric(cna, "4.0", 9.1)],
    cvssMetricV31: [metric(nvd, "3.1", 6.5)],
    cvssMetricV2: [metric(nvd, "2.0", 7.1)],
  },
  weaknesses: [
    { source: cna, type: "Secondary", description: [{ lang: "en", value: "CWE-456" }] },
    { source: nvd, type: "Primary", description: [{ lang: "en", value: "CWE-123" }] },
  ],
  descriptions: [{ value: 'Ignored Unicode Å text, delimiters } ] { and escaped "quotes" \\' }],
  references: [{ url: "https://example.com/fixture" }],
};
function feed(rows: unknown[], stamp = "2002-12-31T03:05:31-05:00", extra = {}, corrupt = false) {
  const document = {
    format: "NVD_CVE",
    version: "2.0",
    totalResults: rows.length,
    resultsPerPage: rows.length,
    startIndex: 0,
    vulnerabilities: rows.map((cve) => ({ cve })),
    ...extra,
  };
  const raw = JSON.stringify(document, null, 2) + (corrupt ? "extra" : "");
  const gzip = gzipSync(raw);
  const meta = [
    "lastModifiedDate:" + stamp,
    "size:" + Buffer.byteLength(raw),
    "zipSize:" + (gzip.length + 50),
    "gzSize:" + gzip.length,
    "sha256:" + sha(raw).toUpperCase(),
    "",
  ].join("\r\n");
  return { meta, gzip, checksum: sha(raw) };
}

function fake(data: Record<string, ReturnType<typeof feed>>) {
  const calls: string[] = [];
  const request: Requester = async (url, init) => {
    assert.equal(init.redirect, "error");
    assert.ok(url.startsWith(base));
    const key = url.slice(base.length);
    assert.ok(!calls.includes(key));
    calls.push(key);
    const year = data[key.slice(0, 4)];
    if (!year) return new Response(null, { status: 404 });
    return new Response(key.endsWith(".meta") ? year.meta : new Uint8Array(year.gzip));
  };
  return { request, calls };
}

function decode(payload: string) {
  assert.ok(Buffer.byteLength(payload) < 900000);
  const wrapper = JSON.parse(payload);
  assert.deepEqual(Object.keys(wrapper), ["gzip"]);
  const bytes = gunzipSync(Buffer.from(wrapper.gzip, "base64"), { maxOutputLength: 4 * 1024 * 1024 });
  assert.ok(bytes.length < 4 * 1024 * 1024);
  const json = bytes.toString("utf8");
  assert.doesNotMatch(json, /Ignored|fixture|https:|disallowed|@nist|descriptions|references|sourceIdentifier/);
  const records = JSON.parse(json);
  const ids = Object.keys(records);
  assert.deepEqual(ids, [...ids].sort());
  assert.ok(ids.every((id) => /^CVE-\d{4}-\d{4,19}$/.test(id)));
  return records;
}

test("NVD retains only score, CWE and date under exact keys in compressed year buckets", async () => {
  const data = feed([
    row,
    { ...row, id: "CVE-2002-999990", vulnStatus: "Rejected" },
    { ...row, id: "CVE-2002-999991", metrics: {}, weaknesses: [] },
    { ...row, id: "CVE-2002-999992", metrics: { cvssMetricV40: [metric(cna, "4.0", 0)] }, weaknesses: [] },
    { ...row, id: "CVE-2002-999993", metrics: {} },
  ]);
  const { request, calls } = fake({ 2002: data });
  const { snapshot, uploads } = await fetchNvd(request, undefined, now);
  assert.deepEqual(calls, ["2002.meta", "2002.json.gz"]);
  assert.equal(snapshot.count, 3);
  assert.equal(snapshot.updated, "2002-12-31T08:05:31.000Z");
  assert.deepEqual(JSON.parse(snapshot.modified ?? "{}")["2002"], [data.checksum, 3, snapshot.updated]);
  const find = (id: string) => {
    const hash = sha(id);
    const digest = snapshot.shards["y2002" + hash[0]];
    const payload = uploads.get(digest);
    if (!payload) return;
    assert.equal(sha(payload), digest);
    return decode(payload)[id];
  };
  assert.deepEqual(find(row.id), {
    severity: { score: 6.5, version: "3.1" },
    weakness: "CWE-123",
    updated: "2002-12-10",
  });
  assert.deepEqual(find("CVE-2002-999992"), { severity: { score: 0, version: "4.0" }, updated: "2002-12-10" });
  assert.deepEqual(find("CVE-2002-999993"), { weakness: "CWE-123", updated: "2002-12-10" });
  assert.equal(find("CVE-2002-999990"), undefined);
  assert.equal(find("CVE-2002-999991"), undefined);
});

test("NVD upgrades legacy partitions and produces identical payloads regardless of record order", async () => {
  const rows = Array.from({ length: 40 }, (_, i) => ({ ...row, id: "CVE-2002-" + (10000 + i) }));
  const archive = feed(rows);
  const original = await fetchNvd(fake({ 2002: archive }).request, undefined, now);
  const legacy = { ...original.snapshot, version: sha(original.snapshot.modified ?? "") };
  const upgrade = fake({ 2002: archive });
  const converted = await fetchNvd(upgrade.request, legacy, now);
  assert.deepEqual(upgrade.calls, ["2002.meta", "2002.json.gz"]);
  assert.notEqual(converted.snapshot.version, legacy.version);
  assert.deepEqual(converted, original);
  const reversed = await fetchNvd(fake({ 2002: feed(rows.reverse()) }).request, undefined, now);
  assert.deepEqual(original.uploads, reversed.uploads);
  let count = 0;
  for (const [key, hash] of Object.entries(original.snapshot.shards)) {
    const payload = original.uploads.get(hash);
    assert.ok(payload);
    for (const id of Object.keys(decode(payload))) {
      assert.equal(key, "y2002" + sha(id)[0]);
      count++;
    }
  }
  assert.equal(count, rows.length);
});

test("NVD rolls forward one year and downloads only changed data", async () => {
  const archive = feed([row]);
  const initial = await fetchNvd(fake({ 2002: archive }).request, undefined, now);
  const next = feed([{ ...row, id: "CVE-2003-999999" }], "2003-01-01T04:00:00Z");
  const rollover = fake({ 2002: archive, 2003: next });
  const time = Date.parse("2003-01-01T06:00:00Z");
  const result = await fetchNvd(rollover.request, initial.snapshot, time);
  assert.deepEqual(rollover.calls, ["2002.meta", "2003.meta", "2003.json.gz"]);
  assert.equal(result.uploads.size, 1);
  assert.equal(result.snapshot.count, 2);
  assert.equal(result.snapshot.updated, "2003-01-01T04:00:00.000Z");
  const same = fake({ 2002: archive, 2003: next });
  const revalidated = await fetchNvd(same.request, result.snapshot, time + 86400000);
  assert.deepEqual(same.calls, ["2002.meta", "2003.meta"]);
  assert.equal(revalidated.uploads.size, 0);
  assert.deepEqual(revalidated.snapshot.shards, result.snapshot.shards);
  const stale = feed([row], "2002-12-30T00:00:00Z");
  await assert.rejects(fetchNvd(fake({ 2002: stale }).request, initial.snapshot, now));
});

test("NVD local import and HTTP reader produce identical manifests", async () => {
  const dir = await mkdtemp(join(tmpdir(), "nulx-nvd-fixture-"));
  const data = feed([row]);
  try {
    await writeFile(join(dir, "2002.meta"), data.meta);
    await writeFile(join(dir, "2002.json.gz"), data.gzip);
    const local = await buildNvd(dir, now);
    assert.deepEqual(local, await fetchNvd(fake({ 2002: data }).request, undefined, now));
  } finally {
    await rm(join(dir, "2002.meta"), { force: true });
    await rm(join(dir, "2002.json.gz"), { force: true });
    await rmdir(dir);
  }
});

test("NVD rejects corrupt records, oversized files, malformed META and redirects", async () => {
  const valid = feed([row]);
  for (const candidate of [
    feed([row, row]),
    feed([row], undefined, { totalResults: 2 }),
    feed([row], undefined, {}, true),
    feed([{ ...row, id: "CVE-2003-999999" }]),
    feed([{ ...row, metrics: { cvssMetricV2: [metric(nvd, "2.0", 11)] } }]),
    feed([row], "2002-12-31T17:00:00Z"),
    feed([row], "2002-12-01T00:00:00Z"),
    { ...valid, gzip: valid.gzip.subarray(0, -1) },
    { ...valid, meta: valid.meta.replace(/sha256:[A-F0-9]+/, "sha256:" + "0".repeat(64)) },
    { ...valid, meta: valid.meta.replace(/size:\d+/, "size:900000000") },
    { ...valid, meta: valid.meta.replace(/gzSize:\d+/, "gzSize:32") },
    { ...valid, meta: valid.meta.replace(/size:\d+/, "size:8") },
    { ...valid, meta: valid.meta + "other:1" },
  ])
    await assert.rejects(fetchNvd(fake({ 2002: candidate }).request, undefined, now), {
      message: "NVD score refresh failed",
    });
  await assert.rejects(fetchNvd(async () => Response.redirect("https://example.com/", 302), undefined, now));
  await assert.rejects(
    fetchNvd(
      async () => {
        throw Error("transport detail");
      },
      undefined,
      now,
    ),
    { message: "NVD score refresh failed" },
  );
});
