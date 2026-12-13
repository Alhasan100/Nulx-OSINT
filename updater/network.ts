import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { gunzipSync } from "node:zlib";
import ipaddr from "ipaddr.js";

// IPtoASN combined TSV. The downloader is the only module that uses the network.
// Network-order hex keeps both 32-bit and 128-bit comparisons exact in JSON.
const MiB = 1024 * 1024;
const maxPayload = 512 * 1024;
const maxRows = 2800;
const maxShards = 350;
type NetworkIndex = {
  count: number;
  excluded: number;
  shards: Record<string, string>;
  uploads: Map<string, string>;
};

function address(text: string) {
  if (text.length > 45 || text.includes("%") || !isIP(text)) throw Error("Invalid network boundary");
  return Buffer.from(ipaddr.parse(text).toByteArray()).toString("hex");
}

export function buildNetwork(gzip: Uint8Array): NetworkIndex {
  if (gzip.byteLength < 18 || gzip.byteLength > 32 * MiB) throw Error("Invalid network download size");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(gunzipSync(gzip, { maxOutputLength: 128 * MiB }));
  } catch {
    throw Error("Invalid compressed network data");
  }

  const result: NetworkIndex = { count: 0, excluded: 0, shards: {}, uploads: new Map() };
  const last = { n4: "", n6: "" };
  const assigned = { n4: 0, n6: 0 };
  let key = "";
  let size = 2; // JSON brackets
  const rows: string[] = [];
  function flush() {
    if (!rows.length) return;
    if (result.uploads.size >= maxShards) throw Error("Network index exceeds the partition limit");
    const payload = "[" + rows.join(",") + "]";
    const hash = createHash("sha256").update(payload).digest("hex");
    result.shards[key] = hash;
    result.uploads.set(hash, payload);
    rows.length = 0;
    size = 2;
  }

  // Parse one row at a time without retaining a second copy of the entire TSV.
  let start = 0;
  while (start < text.length) {
    const lineBreak = text.indexOf("\n", start);
    const stop = lineBreak < 0 ? text.length : lineBreak;
    if (stop - start > 2048) throw Error("Network row too long");
    const fields = text.slice(start, stop).replace(/\r$/, "").split("\t");
    start = stop + 1;
    if (fields.length !== 5) throw Error("Invalid network columns");
    const [from, to, number, country, name] = fields;
    const low = address(from);
    const high = address(to);
    const family = low.length === 8 ? "n4" : "n6";
    if (low.length !== high.length || high < low || low <= last[family])
      throw Error("Unordered or overlapping network ranges");
    last[family] = high;
    if (!/^(?:0|[1-9]\d{0,9})$/.test(number) || Number(number) > 4294967295)
      throw Error("Invalid network number");
    if (number === "0") {
      if (country !== "None" || name !== "Not routed") throw Error("Invalid unassigned network");
      result.excluded++;
      continue;
    }
    const code = country === "Unknown" ? "" : country;
    if (country !== "Unknown" && !/^[A-Z]{2}$/.test(code)) throw Error("Invalid network country");
    const organization = name.replace(/[\p{Cc}\p{Cf}\s]+/gu, " ").trim();
    if (!organization || organization.length > 512) throw Error("Invalid network name");
    const row = JSON.stringify([low, high, Number(number), code, organization]);
    const bytes = Buffer.byteLength(row);
    // Prefer a stable address boundary near the size cap. After an insertion,
    // later partitions can keep their previous hash and need no new upload.
    const boundary = rows.length >= 2200 && low.endsWith(family === "n4" ? "00000" : "0".repeat(26));
    if (!key.startsWith(family) || boundary || rows.length >= maxRows || size + 1 + bytes > maxPayload) flush();
    if (!rows.length) key = family + low;
    size += bytes + Number(rows.length !== 0);
    rows.push(row);
    result.count++;
    assigned[family]++;
  }
  flush();
  if (!assigned.n4 || !assigned.n6) throw Error("Missing network address family");
  return result;
}
