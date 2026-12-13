import { createHash } from "node:crypto";
import { open } from "node:fs/promises";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import type { Snapshot } from "./format.ts";
import type { Requester } from "./refresh.ts";

const MiB = 1024 * 1024;
const sha = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
// Older snapshots used uncompressed dictionaries with hashed keys.
const version = (history: string) => sha("nvd-gzip-id-v1\0" + history);
const first = 2002;
const endpoint = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-";
const hex = /^[0-9a-f]{64}$/;
type History = Record<string, [string, number, string]>;
type Reader = (year: number, ext: "meta" | "json.gz", limit: number) => Promise<Buffer>;
type Row = { severity?: { score: number; version: string }; weakness?: string; updated?: string };
type Attribution = { source?: string; type?: string };
type Metric = Attribution & { cvssData?: { version?: string; baseScore?: number } };
type Weakness = Attribution & { description?: { lang?: string; value?: string }[] };
type Entry = {
  id: string;
  vulnStatus: string;
  sourceIdentifier?: string;
  lastModified?: string;
  metrics?: Record<string, Metric[]>;
  weaknesses?: Weakness[];
};

function check(ok: unknown): asserts ok {
  if (!ok) throw Error("Invalid NVD score feed");
}

function metadata(bytes: Buffer, time: number) {
  const match =
    /^lastModifiedDate:([0-9T:Z.+-]+)\r?\nsize:(\d{1,10})\r?\nzipSize:(\d{1,10})\r?\ngzSize:(\d{1,10})\r?\nsha256:([a-fA-F0-9]{64})\r?\n?$/.exec(
      bytes.toString("utf8"),
    );
  check(match);
  const [, stamp, raw, zip, gz, checksum] = match;
  const size = Number(raw),
    gzSize = Number(gz);
  const date = Date.parse(stamp);
  check(
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(stamp) &&
      new Date(stamp.slice(0, 10)).toISOString().slice(0, 10) === stamp.slice(0, 10) &&
      date > 0 &&
      date <= time + 300000 &&
      size > 0 &&
      size <= 768 * MiB &&
      Number(zip) > 0 &&
      Number(zip) <= 128 * MiB &&
      gzSize > 0 &&
      gzSize <= 128 * MiB,
  );
  return { size, gzSize, checksum: checksum.toLowerCase(), updated: new Date(date).toISOString() };
}

const versions = [
  ["cvssMetricV40", "4.0"],
  ["cvssMetricV31", "3.1"],
  ["cvssMetricV30", "3.0"],
  ["cvssMetricV2", "2.0"],
] as const;

// Prefer an NVD primary assessment, then the assigning authority. Within
// each source priority, the first usable score uses the newest CVSS scheme.
function summary(cve: Entry): Row | undefined {
  if (cve.vulnStatus.toLowerCase() === "rejected") return;
  const priority = (entry: Attribution) => {
    if (entry.source === "nvd@nist.gov") return entry.type === "Primary" ? 3 : 1;
    return entry.source && entry.source === cve.sourceIdentifier ? 2 : 0;
  };
  const row: Row = {};
  let scorePriority = 0,
    weaknessPriority = 0;
  for (const [key, version] of versions) {
    const metrics = cve.metrics?.[key] ?? [];
    check(Array.isArray(metrics));
    for (const metric of metrics) {
      const rank = priority(metric);
      const data = metric.cvssData;
      if (rank <= scorePriority || data?.version !== version) continue;
      const score = data.baseScore;
      check(typeof score === "number" && Number.isFinite(score) && score >= 0 && score <= 10);
      row.severity = { score, version };
      scorePriority = rank;
    }
  }
  for (const weakness of cve.weaknesses ?? []) {
    const rank = priority(weakness);
    if (rank <= weaknessPriority) continue;
    for (const entry of weakness.description ?? []) {
      if (entry.lang === "en" && typeof entry.value === "string" && /^CWE-[1-9]\d{0,6}$/.test(entry.value)) {
        row.weakness = entry.value;
        weaknessPriority = rank;
        break;
      }
    }
  }
  if (!row.severity && !row.weakness) return;
  if (cve.lastModified) {
    const date = cve.lastModified.slice(0, 10);
    check(/^\d{4}-\d\d-\d\d$/.test(date) && new Date(date).toISOString().slice(0, 10) === date);
    row.updated = date;
  }
  return row;
}

// A yearly feed can exceed V8's maximum string size. Walk the UTF-8 bytes
// and decode a single complete JSON object at a time. Quoted delimiters,
// escaped quotes and nested objects cannot split a record.
function* entries(raw: Buffer) {
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const field = raw.subarray(0, 4096).indexOf('"vulnerabilities"');
  const begin = raw.indexOf(91, field);
  check(field >= 0 && begin > field && begin < 4096);
  let i = begin + 1,
    total = 0;
  function space() {
    while (raw[i] === 32 || raw[i] === 13 || raw[i] === 10 || raw[i] === 9) i++;
  }
  space();
  while (raw[i] !== 93) {
    if (total) {
      check(raw[i++] === 44);
      space();
    }
    const start = i;
    check(raw[i++] === 123);
    let depth = 1,
      quoted = false;
    while (depth && i < raw.length) {
      const code = raw[i++];
      if (quoted) {
        if (code === 92) i++;
        else if (code === 34) quoted = false;
      } else if (code === 34) quoted = true;
      else if (code === 123) depth++;
      else if (code === 125) depth--;
    }
    check(!depth && i - start <= 16 * MiB && ++total <= 250000);
    const record = JSON.parse(decoder.decode(raw.subarray(start, i)));
    yield record.cve as Entry;
    space();
  }
  check(raw.length - i <= 4096);
  const envelope = JSON.parse(decoder.decode(raw.subarray(0, begin + 1)) + decoder.decode(raw.subarray(i)));
  check(
    envelope.format === "NVD_CVE" &&
      envelope.version === "2.0" &&
      Array.isArray(envelope.vulnerabilities) &&
      !envelope.vulnerabilities.length &&
      envelope.startIndex === 0 &&
      envelope.totalResults === total &&
      envelope.resultsPerPage === total,
  );
}

function partition(
  year: number,
  meta: ReturnType<typeof metadata>,
  archive: Buffer,
  shards: Record<string, string>,
  uploads: Map<string, string>,
) {
  check(archive.length === meta.gzSize);
  const raw = gunzipSync(archive, { maxOutputLength: meta.size });
  check(raw.length === meta.size && sha(raw) === meta.checksum);
  const groups = new Map<string, Record<string, Row>>();
  const seen = new Set<string>();
  let count = 0;
  for (const cve of entries(raw)) {
    check(typeof cve.id === "string");
    const match = /^CVE-(\d{4})-\d{4,19}$/.exec(cve.id);
    check(
      match &&
        Math.max(first, Number(match[1])) === year &&
        typeof cve.vulnStatus === "string" &&
        cve.vulnStatus.length &&
        !seen.has(cve.id),
    );
    seen.add(cve.id);
    const row = summary(cve);
    if (!row) continue;
    const hash = sha(cve.id);
    const key = "y" + year + hash[0];
    const group = groups.get(key) ?? {};
    group[cve.id] = row;
    groups.set(key, group);
    count++;
  }
  for (const key of [...groups.keys()].sort()) {
    const group = groups.get(key);
    check(group);
    const json = JSON.stringify(
      Object.fromEntries(
        Object.keys(group)
          .sort()
          .map((id) => [id, group[id]]),
      ),
    );
    check(Buffer.byteLength(json) < 4 * MiB);
    const payload = JSON.stringify({ gzip: gzipSync(json).toString("base64") });
    check(payload.length < 900000);
    const hash = sha(payload);
    shards[key] = hash;
    uploads.set(hash, payload);
  }
  return count;
}

async function assemble(read: Reader, prev: Snapshot | undefined, time: number) {
  const last = new Date(time).getUTCFullYear();
  check(Number.isSafeInteger(time) && last >= first && last <= 2100);
  const old: History = prev ? JSON.parse(prev.modified ?? "") : {};
  const compatible = prev && prev.version === version(prev.modified ?? "");
  const history: History = {};
  const shards: Record<string, string> = {};
  const uploads = new Map<string, string>();
  let count = 0,
    latest = 0;
  for (let year = first; year <= last; year++) {
    const meta = metadata(await read(year, "meta", 4096), time);
    latest = Math.max(latest, Date.parse(meta.updated));
    const prior = old[year];
    if (prior) {
      check(
        Array.isArray(prior) &&
          prior.length === 3 &&
          hex.test(prior[0]) &&
          Number.isSafeInteger(prior[1]) &&
          prior[1] >= 0 &&
          prior[1] <= 250000 &&
          Date.parse(prior[2]) <= Date.parse(meta.updated),
      );
    }
    let rows = 0;
    if (compatible && prior && prior[0] === meta.checksum) {
      rows = prior[1];
      let retained = 0;
      for (const digit of "0123456789abcdef") {
        const key = "y" + year + digit;
        const hash = prev.shards[key];
        if (!hash) continue;
        check(hex.test(hash));
        shards[key] = hash;
        retained++;
      }
      check(rows >= 1000 ? retained === 16 : rows ? retained > 0 : retained === 0);
    } else {
      rows = partition(year, meta, await read(year, "json.gz", meta.gzSize), shards, uploads);
      if (prior) check(rows >= prior[1] * 0.85);
    }
    check(year === last || rows > 0);
    count += rows;
    history[year] = [meta.checksum, rows, meta.updated];
  }
  check(count > 0 && (last < 2026 || count >= 200000) && time - latest <= 14 * 86400000);
  if (prev) check(prev.updated && latest >= Date.parse(prev.updated) && count >= prev.count * 0.9);
  const modified = JSON.stringify(history);
  const snapshot: Snapshot = {
    version: version(modified),
    modified,
    updated: new Date(latest).toISOString(),
    fetched: new Date(time).toISOString(),
    count,
    excluded: 0,
    shards,
  };
  check(Buffer.byteLength(JSON.stringify(snapshot)) <= 46000);
  return { snapshot, uploads };
}

export async function fetchNvd(request: Requester, prev: Snapshot | undefined, time: number) {
  try {
    return await assemble(
      async (year, ext, limit) => {
        const response = await request(endpoint + year + "." + ext, {
          headers: { "User-Agent": "Nulx OSINT / contact@nulxlinux.com", "Accept-Encoding": "identity" },
          redirect: "error",
          signal: AbortSignal.timeout(ext === "meta" ? 20000 : 120000),
        });
        check(
          response.status === 200 &&
            !response.redirected &&
            response.body &&
            Number(response.headers.get("content-length")) <= limit,
        );
        const chunks: Uint8Array[] = [];
        let length = 0;
        for await (const chunk of response.body) {
          length += chunk.byteLength;
          check(length <= limit);
          chunks.push(chunk);
        }
        return Buffer.concat(chunks, length);
      },
      prev,
      time,
    );
  } catch {
    throw Error("NVD score refresh failed");
  }
}

export async function buildNvd(dir: string, time: number) {
  try {
    return await assemble(
      async (year, ext, limit) => {
        const file = await open(join(dir, year + "." + ext), "r");
        try {
          const info = await file.stat();
          check(info.isFile() && info.size <= limit);
          return await file.readFile();
        } finally {
          await file.close();
        }
      },
      undefined,
      time,
    );
  } catch {
    throw Error("NVD score archive validation failed");
  }
}
