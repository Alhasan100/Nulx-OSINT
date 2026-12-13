import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { mkdtemp, open, rm, rmdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import type { Snapshot } from "./format.ts";
import type { Requester } from "./refresh.ts";

const MiB = 1024 * 1024;
const hour = 3600000;
const github = "https://github.com/CVEProject/cvelistV5/releases/download/";
const latest = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest";
const digest = /^[a-f0-9]{64}$/;
const sha = (text: string) => createHash("sha256").update(text).digest("hex");
type Output = { snapshot: Snapshot; uploads: Map<string, string> };
type Asset = { name: string; size: number; digest: string; browser_download_url: string; state?: string };

function check(condition: unknown): asserts condition {
  if (!condition) throw Error("Invalid CVE release");
}

function validateRelease(time: number, day: string, updated: string, prev?: Snapshot) {
  const stamp = Date.parse(updated);
  const midnight = Date.parse(day);
  check(
    Number.isSafeInteger(time) &&
      /^\d{4}-\d\d-\d\d$/.test(day) &&
      new Date(midnight).toISOString().slice(0, 10) === day &&
      /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(updated) &&
      new Date(stamp).toISOString().slice(0, 19) === updated.slice(0, 19) &&
      stamp >= midnight - 300000 &&
      stamp <= time + 300000 &&
      time - stamp <= 36 * hour &&
      time - midnight <= 60 * hour,
  );
  if (prev) {
    check(prev.updated && stamp >= Date.parse(prev.updated) && prev.etag && day >= prev.etag);
    check(digest.test(prev.version) && prev.modified && digest.test(prev.modified));
  }
}

function get(request: Requester, url: string, timeout = 25000) {
  return request(url, {
    headers: { "User-Agent": "Nulx OSINT / contact@nulxlinux.com", "Accept-Encoding": "identity" },
    redirect: "manual",
    signal: AbortSignal.timeout(timeout),
  });
}

async function release(request: Requester, time: number, prev?: Snapshot) {
  const res = await get(request, latest);
  check(res.status === 200 && res.body && Number(res.headers.get("content-length")) <= MiB);
  const parts: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of res.body) {
    length += chunk.byteLength;
    check(length <= MiB);
    parts.push(chunk);
  }
  const metadata = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts)));
  check(
    metadata.draft === false &&
      metadata.prerelease === false &&
      metadata.author?.login === "github-actions[bot]" &&
      typeof metadata.tag_name === "string" &&
      typeof metadata.published_at === "string" &&
      Array.isArray(metadata.assets) &&
      metadata.assets.length <= 50,
  );
  const tag = /^cve_(\d{4}-\d\d-\d\d)_([01]\d|2[0-3])00Z$/.exec(metadata.tag_name);
  check(tag);
  const [, day, hh] = tag;
  const updated: string = metadata.published_at;
  validateRelease(time, day, updated, prev);
  const slot = Date.parse(day + "T" + hh + ":00:00Z");
  check(slot <= Date.parse(updated) + 300000 && time - slot <= 36 * hour);
  const assets: Asset[] = metadata.assets;
  function select(names: string[], min: number, max: number, optional = false) {
    const matches = assets.filter((a) => names.includes(a.name));
    if (optional && !matches.length) return;
    const asset = matches[0];
    check(
      matches.length === 1 &&
        (!asset.state || asset.state === "uploaded") &&
        asset.browser_download_url === github + metadata.tag_name + "/" + asset.name &&
        typeof asset.digest === "string" &&
        /^sha256:[a-f0-9]{64}$/.test(asset.digest) &&
        Number.isSafeInteger(asset.size) &&
        asset.size >= min &&
        asset.size <= max,
    );
    return asset;
  }
  const baseName = day + "_all_CVEs_at_midnight.zip";
  const base = select([baseName, baseName + ".zip"], 100 * MiB, 1024 * MiB);
  check(base);
  const delta = select([day + "_delta_CVEs_at_" + hh + "00Z.zip"], 22, 128 * MiB, hh === "00");
  return { base, delta, day, updated };
}

async function download(request: Requester, asset: Asset, path: string) {
  const redirect = await get(request, asset.browser_download_url);
  await redirect.body?.cancel();
  check(redirect.status === 302);
  const destination = new URL(redirect.headers.get("location") ?? "");
  check(
    destination.origin === "https://release-assets.githubusercontent.com" &&
      !destination.username &&
      !destination.password &&
      !destination.hash,
  );
  const res = await get(request, destination.href, 180000);
  const declared = res.headers.get("content-length");
  check(res.status === 200 && res.body && (declared === null || Number(declared) === asset.size));
  const file = await open(path, "wx", 0o600);
  try {
    let length = 0;
    const hash = createHash("sha256");
    for await (const bytes of res.body) {
      length += bytes.byteLength;
      check(length <= asset.size);
      hash.update(bytes);
      await file.writeFile(bytes);
    }
    check(length === asset.size && "sha256:" + hash.digest("hex") === asset.digest);
  } finally {
    await file.close();
  }
}

// Only the Python helper's reduced advisory fields may enter the exact-ID index.
// A malformed record or a failed helper invalidates the entire candidate snapshot.
const fields = new Set([
  "id",
  "state",
  "published",
  "updated",
  "assigner",
  "products",
  "severity",
  "weakness",
  "advisories",
  "ssvc",
]);
function record(line: string) {
  const row = JSON.parse(line);
  check(
    typeof row.id === "string" &&
      /^CVE-\d{4}-\d{4,19}$/.test(row.id) &&
      (row.state === "PUBLISHED" || row.state === "REJECTED") &&
      Object.keys(row).every((key) => fields.has(key)),
  );
  return row as { id: string; state: "PUBLISHED" | "REJECTED" };
}

async function* records(path: string, mode: "cve" | "delta") {
  const child = spawn(
    process.platform === "win32" ? "python" : "python3",
    ["-I", "-S", "-B", fileURLToPath(new URL("./advisories.py", import.meta.url)), path, mode],
    {
      windowsHide: true,
      timeout: mode === "cve" ? 300000 : 60000,
      stdio: ["ignore", "pipe", "ignore"],
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TEMP: process.env.TEMP,
        TMP: process.env.TMP,
        TMPDIR: process.env.TMPDIR,
      },
    },
  );
  const closed = new Promise<boolean>((resolve) => {
    child.once("error", () => resolve(false));
    child.once("close", (code) => resolve(code === 0));
  });
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let pending = "";
  try {
    for await (const bytes of child.stdout) {
      const lines = (pending + decoder.decode(bytes, { stream: true })).split("\n");
      pending = lines.pop() ?? "";
      check(pending.length <= 8193);
      for (const raw of lines) {
        const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
        check(line.length > 0 && Buffer.byteLength(line) <= 8192);
        yield record(line);
      }
    }
    check(!pending && !decoder.decode() && (await closed));
  } finally {
    if (child.exitCode === null && !child.killed) child.kill();
    await closed;
  }
}

async function partitions(path: string, mode: "cve" | "delta", output: Output) {
  const baseline = mode === "cve";
  const groups = new Map<string, { bytes: number; rows: Map<string, string> }>();
  let count = 0;
  for await (const entry of records(path, mode)) {
    const key = (baseline ? "b" : "d") + sha(entry.id).slice(0, baseline ? 2 : 1);
    const group = groups.get(key) ?? { bytes: 2, rows: new Map<string, string>() };
    const value = JSON.stringify(entry);
    group.bytes += entry.id.length + 3 + Buffer.byteLength(value) + Number(group.rows.size > 0);
    check(!group.rows.has(entry.id) && group.bytes <= 4 * MiB && ++count <= (baseline ? 1000000 : 50000));
    group.rows.set(entry.id, value);
    groups.set(key, group);
  }
  if (baseline) check(groups.size === 256 && count >= 200000);
  for (const key of [...groups.keys()].sort()) {
    const group = groups.get(key);
    check(group);
    const entries = [...group.rows.keys()].sort().map((id) => JSON.stringify(id) + ":" + group.rows.get(id));
    const json = "{" + entries.join(",") + "}";
    check(Buffer.byteLength(json) === group.bytes);
    const body = JSON.stringify({ gzip: gzipSync(json, { level: 6 }).toString("base64") });
    check(body.length <= 900000);
    const hash = sha(body);
    output.snapshot.shards[key] = hash;
    output.uploads.set(hash, body);
    groups.delete(key);
  }
  return count;
}

async function assemble(
  basePath: string | undefined,
  deltaPath: string | undefined,
  prev: Snapshot | undefined,
  time: number,
  day: string,
  updated: string,
  baselineDigest: string,
  version: string,
): Promise<Output> {
  validateRelease(time, day, updated, prev);
  check(digest.test(baselineDigest) && digest.test(version));
  const snapshot: Snapshot = {
    version,
    modified: baselineDigest,
    etag: day,
    updated,
    fetched: new Date(time).toISOString(),
    count: 0,
    excluded: 0,
    shards: {},
  };
  const output = { snapshot, uploads: new Map<string, string>() };
  if (basePath) {
    snapshot.count = await partitions(basePath, "cve", output);
    if (prev) check(snapshot.count >= prev.count * 0.9);
  } else {
    check(prev && prev.etag === day && Number.isSafeInteger(prev.count) && prev.count >= 200000);
    snapshot.count = prev.count;
    snapshot.modified = prev.modified;
    const reusingDelta = !deltaPath && prev.version === version;
    for (const [key, hash] of Object.entries(prev.shards)) {
      check(/^(?:b[a-f0-9]{2}|d[a-f0-9])$/.test(key) && digest.test(hash));
      if (key.startsWith("b") || reusingDelta) snapshot.shards[key] = hash;
    }
    check(Object.keys(snapshot.shards).filter((k) => k.startsWith("b")).length === 256);
    if (reusingDelta) return output;
  }
  // Each hourly delta is cumulative. Prior delta buckets must not survive a replacement.
  if (deltaPath) await partitions(deltaPath, "delta", output);
  else check(version === snapshot.modified);
  return output;
}

async function verifyFile(path: string, expected: string, max: number) {
  const hash = createHash("sha256");
  let length = 0;
  for await (const chunk of createReadStream(path)) {
    length += chunk.length;
    check(length <= max);
    hash.update(chunk);
  }
  check(length >= 22 && hash.digest("hex") === expected);
}

export async function buildCve(
  basePath: string | undefined,
  deltaPath: string | undefined,
  prev: Snapshot | undefined,
  time: number,
  day: string,
  updated: string,
  baselineDigest: string,
  version: string,
): Promise<Output> {
  try {
    if (basePath) await verifyFile(basePath, baselineDigest, 1024 * MiB);
    if (deltaPath) await verifyFile(deltaPath, version, 128 * MiB);
    return await assemble(basePath, deltaPath, prev, time, day, updated, baselineDigest, version);
  } catch {
    throw Error("CVE catalog validation failed");
  }
}

export async function fetchCve(request: Requester, prev: Snapshot | undefined, time: number): Promise<Output> {
  try {
    const { day, updated, base, delta } = await release(request, time, prev);
    const reuse = prev?.etag === day;
    // The same midnight data may be repackaged with a new outer ZIP timestamp.
    const baselineDigest = reuse ? prev.modified : base.digest.slice(7);
    check(baselineDigest);
    const version = delta?.digest.slice(7) ?? baselineDigest;
    const needDelta = Boolean(delta && (!reuse || prev.version !== version));
    if (reuse && !needDelta) {
      check(prev.version === version);
      return await assemble(undefined, undefined, prev, time, day, updated, baselineDigest, version);
    }
    const dir = await mkdtemp(join(tmpdir(), "nulx-cve-"));
    const basePath = join(dir, "baseline.zip");
    const deltaPath = join(dir, "delta.zip");
    try {
      if (!reuse) await download(request, base, basePath);
      if (delta && needDelta) await download(request, delta, deltaPath);
      return await assemble(
        reuse ? undefined : basePath,
        needDelta ? deltaPath : undefined,
        prev,
        time,
        day,
        updated,
        baselineDigest,
        version,
      );
    } finally {
      await Promise.all([rm(basePath, { force: true }), rm(deltaPath, { force: true })]);
      await rmdir(dir);
    }
  } catch {
    // Network exceptions can contain signed redirect URLs. Never propagate them.
    throw Error("CVE release refresh failed");
  }
}
