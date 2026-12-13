import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import { buildCve, fetchCve } from "../updater/cve.ts";
import type { Snapshot } from "../updater/format.ts";
import type { Requester } from "../updater/refresh.ts";

// Every request terminates in an in-memory response. Tests use fictional rejected IDs.
const day = "2026-03-05";
const updated = "2026-03-05T05:10:00Z";
const time = Date.parse(updated) + 60000;
const endpoint = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest";
const target = "https://release-assets.githubusercontent.com/fixture?temporary=test-value";
const sha = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const midnight = sha("original midnight archive");
const previous: Snapshot = {
  updated: "2026-03-05T04:11:00Z",
  fetched: "2026-03-05T04:12:00Z",
  etag: day,
  modified: midnight,
  version: sha("previous cumulative file"),
  count: 300000,
  excluded: 0,
  shards: Object.fromEntries(
    Array.from({ length: 256 }, (_, i) => ["b" + i.toString(16).padStart(2, "0"), sha(String(i))]),
  ),
};
previous.shards.df = sha("previous delta");
previous.shards.de = sha("another old delta");

function release(version = previous.version, size = 300) {
  const tag = "cve_" + day + "_0500Z";
  const asset = (name: string, hash: string, bytes: number) => ({
    name,
    size: bytes,
    digest: "sha256:" + hash,
    browser_download_url: "https://github.com/CVEProject/cvelistV5/releases/download/" + tag + "/" + name,
  });
  return {
    draft: false,
    prerelease: false,
    author: { login: "github-actions[bot]" },
    tag_name: tag,
    published_at: updated,
    assets: [
      asset(day + "_all_CVEs_at_midnight.zip.zip", sha("repackaged baseline"), 700000000),
      asset(day + "_delta_CVEs_at_0500Z.zip", version, size),
    ],
  };
}

function fixture(ids: string[]) {
  const result = spawnSync(
    process.platform === "win32" ? "python" : "python3",
    [
      "-I",
      "-S",
      "-B",
      "-c",
      [
        "import io, json, sys, zipfile",
        "data = io.BytesIO()",
        "with zipfile.ZipFile(data,'w') as archive:",
        "  archive.writestr('deltaCves/delta.json','{}')",
        "  for item in json.load(sys.stdin):",
        "    meta = dict(cveId=item, state='REJECTED', dateUpdated='2026-03-05T03:00:00Z')",
        "    row = dict(dataType='CVE_RECORD', dataVersion='5.1', cveMetadata=meta)",
        "    archive.writestr('deltaCves/'+item+'.json',json.dumps(row))",
        "sys.stdout.buffer.write(data.getvalue())",
      ].join("\n"),
    ],
    { input: JSON.stringify(ids), windowsHide: true },
  );
  assert.equal(result.status, 0);
  return result.stdout;
}

test("CVE same-day revalidation preserves all prior hashes and performs no ZIP download", async () => {
  let calls = 0;
  const { snapshot, uploads } = await fetchCve(
    async (url, init) => {
      calls++;
      assert.equal(url, endpoint);
      assert.equal(init.redirect, "manual");
      assert.equal(new Headers(init.headers).has("Authorization"), false);
      return Response.json(release());
    },
    previous,
    time,
  );
  assert.equal(calls, 1);
  assert.equal(uploads.size, 0);
  assert.equal(snapshot.modified, midnight);
  assert.equal(snapshot.version, previous.version);
  assert.deepEqual(snapshot.shards, previous.shards);
  assert.equal(snapshot.updated, updated);
  assert.equal(snapshot.fetched, new Date(time).toISOString());
  const local = await buildCve(undefined, undefined, previous, time, day, updated, midnight, previous.version);
  assert.deepEqual(local.snapshot, snapshot);
});

test("CVE cumulative delta replaces the old overlay without republishing the baseline", async () => {
  const id = "CVE-2099-9999";
  const file = fixture([id]);
  const data = release(sha(file), file.length);
  const calls: string[] = [];
  const request: Requester = async (url, init) => {
    calls.push(url);
    assert.equal(init.redirect, "manual");
    if (url === endpoint) return Response.json(data);
    if (url === data.assets[1].browser_download_url) return Response.redirect(target, 302);
    assert.equal(url, target);
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(file.subarray(0, 20));
        controller.enqueue(file.subarray(20));
        controller.close();
      },
    });
    return new Response(stream);
  };
  const { snapshot, uploads } = await fetchCve(request, previous, time);
  assert.equal(calls.length, 3);
  assert.equal(snapshot.count, previous.count);
  assert.equal(snapshot.excluded, 0);
  assert.equal(snapshot.modified, midnight);
  assert.equal(snapshot.version, sha(file));
  assert.equal(snapshot.shards.b00, previous.shards.b00);
  assert.equal(Object.keys(snapshot.shards).length, 257);
  assert.equal(uploads.size, 1);
  const key = "d" + sha(id).slice(0, 1);
  const payload = uploads.get(snapshot.shards[key]);
  assert.ok(payload);
  assert.equal(sha(payload), snapshot.shards[key]);
  const rows = JSON.parse(gunzipSync(Buffer.from(JSON.parse(payload).gzip, "base64")).toString("utf8"));
  assert.deepEqual(Object.keys(rows), [id]);
  assert.equal(rows[id].id, id);
  assert.equal(rows[id].state, "REJECTED");
});

test("CVE rejects incomplete, stale and regressed releases before requesting an asset", async () => {
  const normal = release();
  for (const candidate of [
    { ...normal, draft: true },
    { ...normal, prerelease: true },
    { ...normal, author: { login: "unknown" } },
    { ...normal, tag_name: "cve_2026-03-05_0501Z" },
    { ...normal, assets: normal.assets.slice(0, 1) },
    { ...normal, assets: [...normal.assets, normal.assets[1]] },
    { ...normal, assets: [{ ...normal.assets[0], digest: "sha256:bad" }, normal.assets[1]] },
    { ...normal, assets: [normal.assets[0], { ...normal.assets[1], size: 999999999 }] },
    { ...normal, assets: [normal.assets[0], { ...normal.assets[1], browser_download_url: target }] },
    { ...normal, published_at: "2026-03-05T02:00:00Z" },
  ]) {
    let calls = 0;
    await assert.rejects(
      fetchCve(
        async () => {
          calls++;
          return Response.json(candidate);
        },
        previous,
        time,
      ),
    );
    assert.equal(calls, 1);
  }
  await assert.rejects(fetchCve(async () => Response.json(normal), previous, time + 48 * 3600000));
  const broken = { ...previous, shards: { ...previous.shards } };
  delete broken.shards.bfe;
  await assert.rejects(fetchCve(async () => Response.json(normal), broken, time));
});

test("CVE empty cumulative archive removes all prior delta partitions", async () => {
  const file = fixture([]);
  const metadata = release(sha(file), file.length);
  const { snapshot, uploads } = await fetchCve(
    async (url) => {
      if (url === endpoint) return Response.json(metadata);
      if (url === metadata.assets[1].browser_download_url) return Response.redirect(target, 302);
      return new Response(new Uint8Array(file));
    },
    previous,
    time,
  );
  assert.equal(uploads.size, 0);
  assert.equal(snapshot.count, previous.count);
  assert.equal(Object.keys(snapshot.shards).length, 256);
  assert.ok(Object.keys(snapshot.shards).every((key) => key.startsWith("b")));
});

test("CVE restricts redirects and never forwards transport errors or release content", async () => {
  const data = release(sha("new delta"));
  for (const destination of [
    "https://example.com/file",
    "https://release-assets.githubusercontent.com.example/file",
    "https://name@release-assets.githubusercontent.com/file",
    "http://release-assets.githubusercontent.com/f",
  ]) {
    let calls = 0;
    await assert.rejects(
      fetchCve(
        async () => {
          calls++;
          return calls === 1 ? Response.json(data) : Response.redirect(destination, 302);
        },
        previous,
        time,
      ),
      { message: "CVE release refresh failed" },
    );
    assert.equal(calls, 2);
  }
  for (const finish of [
    () => new Response(new Uint8Array(300)),
    () => new Response(new Uint8Array(299)),
    () => new Response(new Uint8Array(301)),
    () => Response.redirect(target, 302),
    () => {
      throw Error(target);
    },
  ]) {
    let calls = 0;
    await assert.rejects(
      fetchCve(
        async () => {
          calls++;
          return calls === 1 ? Response.json(data) : calls === 2 ? Response.redirect(target, 302) : finish();
        },
        previous,
        time,
      ),
      { message: "CVE release refresh failed" },
    );
    assert.equal(calls, 3);
  }
});
