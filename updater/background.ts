import { createHash } from "node:crypto";
import { buildLite } from "./lite.ts";
import type { Snapshot } from "./format.ts";
import type { Requester } from "./refresh.ts";

const digest = (data: Uint8Array | string) => createHash("sha256").update(data).digest("hex");
const MiB = 1024 * 1024;
const host = "https://github.com/NetworkCats/IPinfoLite-Download";
const metadata = "https://api.github.com/repos/NetworkCats/IPinfoLite-Download/releases/latest";
const get = (request: Requester, url: string, seconds = 25) =>
  request(url, {
    headers: { "User-Agent": "Nulx OSINT / contact@nulxlinux.com" },
    redirect: "manual",
    signal: AbortSignal.timeout(seconds * 1000),
  });
async function read(res: Response, max: number) {
  if (res.status !== 200 || !res.body || Number(res.headers.get("content-length")) > max)
    throw Error("Invalid download");
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of res.body) {
    length += chunk.byteLength;
    if (length > max) throw Error("Incomplete download");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}
function compatible(prev: Snapshot | undefined, updated: string, now: number) {
  if (
    !(Date.parse(updated) <= now + 300000) ||
    (prev?.updated && Date.parse(updated) < Date.parse(prev.updated))
  )
    throw Error("Unexpected release time");
}
export function liteIndex(csv: Uint8Array, version: string, updated: string, time: number, prev?: Snapshot) {
  compatible(prev, updated, time);
  if (digest(csv) !== version) throw Error("IPinfo Lite checksum mismatch");
  const { count, excluded, shards, uploads } = buildLite(csv);
  if (
    count < 300000 ||
    (prev && count < prev.count * 0.6) ||
    !Object.keys(shards).some((k) => k.startsWith("n4")) ||
    !Object.keys(shards).some((k) => k.startsWith("n6"))
  )
    throw Error("Incomplete IPinfo directory");
  return {
    snapshot: { version, updated, count, excluded, shards, fetched: new Date(time).toISOString() },
    uploads,
  };
}
export async function fetchLite(request: Requester, prev: Snapshot | undefined, time: number) {
  const res = await get(request, metadata);
  const release = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(await read(res, MiB)));
  const files = release.assets?.filter((a: { name: string }) => a.name === "ipinfo_lite.csv");
  const file = files?.[0];
  if (
    release.draft !== false ||
    release.prerelease !== false ||
    release.author?.login !== "github-actions[bot]" ||
    !/^\d{4}\.\d{2}\.\d{2}$/.test(release.tag_name) ||
    files?.length !== 1 ||
    !/^sha256:[0-9a-f]{64}$/.test(file.digest) ||
    !Number.isSafeInteger(file.size) ||
    file.size < 50 * MiB ||
    file.size > 400 * MiB ||
    typeof file.updated_at !== "string"
  )
    throw Error("Unexpected IPinfo mirror release");
  const version = file.digest.slice(7);
  const updated = file.updated_at;
  compatible(prev, updated, time);
  if (prev && prev.version === version)
    return {
      snapshot: { ...prev, fetched: new Date(time).toISOString() },
      uploads: new Map<string, string>(),
    };
  if (time - Date.parse(updated) > 72 * 3600000) throw Error("Stale IPinfo release");
  const url = host + "/releases/download/" + release.tag_name + "/ipinfo_lite.csv";
  if (file.browser_download_url !== url) throw Error("Unexpected file URL");
  const redirect = await get(request, url);
  if (redirect.status !== 302) throw Error("Missing GitHub asset redirect");
  const target = new URL(redirect.headers.get("location") || "");
  if (target.origin !== "https://release-assets.githubusercontent.com" || target.username || target.password)
    throw Error("Unknown asset host");
  const data = await read(await get(request, target.href, 160), file.size);
  if (data.length !== file.size) throw Error("Truncated IPinfo download");
  return liteIndex(data, version, updated, time, prev);
}
const zone = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export function registryIndex(body: string, prev: Snapshot | undefined, time: number) {
  const data = JSON.parse(body);
  if (data.version !== "1.0" || !Array.isArray(data.services) || typeof data.publication !== "string")
    throw Error("Invalid RDAP bootstrap");
  compatible(prev, data.publication, time);
  const registry: Record<string, string> = Object.create(null);
  let excluded = 0;
  for (const entry of data.services) {
    if (!Array.isArray(entry) || entry.length !== 2 || !Array.isArray(entry[0]) || !Array.isArray(entry[1]))
      throw Error("Malformed RDAP entry");
    const [names, links] = entry;
    const url = links.map((v: string) => new URL(v)).find((v: URL) => v.protocol === "https:");
    if (!url) {
      excluded += names.length;
      continue;
    }
    if (
      url.username ||
      url.password ||
      url.port ||
      !url.hostname.includes(".") ||
      !url.hostname.split(".").every((s: string) => zone.test(s))
    )
      throw Error("Invalid registry");
    for (const name of names) {
      if (typeof name !== "string" || !zone.test(name) || Object.hasOwn(registry, name))
        throw Error("Invalid RDAP suffix");
      registry[name] = url.hostname;
    }
  }
  const count = Object.keys(registry).length;
  if (count < 900 || count > 4000 || !registry.com || !registry.org || (prev && count < prev.count * 0.9))
    throw Error("Incomplete RDAP directory");
  const payload = JSON.stringify(registry);
  const hash = digest(payload);
  const snapshot = {
    version: digest(body),
    count,
    excluded,
    fetched: new Date(time).toISOString(),
    updated: data.publication,
    shards: { s: hash },
  };
  return { snapshot, uploads: new Map([[hash, payload]]) };
}
