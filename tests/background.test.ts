import test from "node:test";
import assert from "node:assert/strict";
import { registryIndex, liteIndex, fetchLite } from "../updater/background.ts";
const time = Date.parse("2026-01-10T12:00:00Z");
const updated = new Date(time).toISOString();
const version = "a".repeat(64);
const metadata = {
  draft: false,
  prerelease: false,
  author: { login: "github-actions[bot]" },
  tag_name: "2026.01.10",
  assets: [
    {
      name: "ipinfo_lite.csv",
      digest: "sha256:" + version,
      size: 64000000,
      updated_at: updated,
      browser_download_url:
        "https://github.com/NetworkCats/IPinfoLite-Download/releases/download/2026.01.10/ipinfo_lite.csv",
    },
  ],
};
test("Revalidate attested metadata without a second file transfer, reject bad hashes and redirects", async () => {
  let calls = 0;
  const prev = { version, updated, shards: {}, count: 440000, excluded: 0, fetched: updated };
  const reused = await fetchLite(
    async () => {
      calls++;
      return Response.json(metadata);
    },
    prev,
    time + 60000,
  );
  assert.equal(calls, 1);
  assert.equal(reused.uploads.size, 0);
  assert.equal(reused.snapshot.fetched, new Date(time + 60000).toISOString());
  assert.throws(() => liteIndex(new Uint8Array(100), version, updated, time), /checksum/);
  await assert.rejects(
    fetchLite(
      async (url) =>
        url.includes("api.github.com")
          ? Response.json(metadata)
          : Response.redirect("https://example.com/other", 302),
      undefined,
      time,
    ),
    /asset host/,
  );
  await assert.rejects(
    fetchLite(async () => Response.json({ ...metadata, draft: true }), undefined, time),
    /Unexpected/,
  );
});
test("Registry directory retains HTTPS hostnames only and rejects incomplete updates", () => {
  const names = ["org", "com", ...Array.from({ length: 900 }, (_, i) => "zone" + i)];
  const body = JSON.stringify({
    version: "1.0",
    publication: updated,
    services: [
      [names, ["https://registry.example/rdap/"]],
      [["example"], ["http://example.org"]],
    ],
  });
  const { snapshot, uploads } = registryIndex(body, undefined, time);
  const stored = JSON.parse(uploads.get(snapshot.shards.s)!);
  assert.equal(stored.org, "registry.example");
  assert.equal(stored.example, undefined);
  assert.equal(snapshot.count, 902);
  assert.equal(snapshot.excluded, 1);
  assert.throws(() => registryIndex(body.replace('"org"', '"com"'), undefined, time));
  assert.throws(() => registryIndex(body.replace("https://", "http://"), undefined, time));
});
