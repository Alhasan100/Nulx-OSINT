import {
  feeds,
  intervals,
  type Index,
  type Feed,
  type StandardFeed,
  type Snapshot,
  groupKey,
  shardId,
  allowsLargeDrop,
  shouldRefresh,
} from "./format.ts";
import { fetchNvd } from "./nvd.ts";
import { fetchCve } from "./cve.ts";
import { buildNetwork } from "./network.ts";
import { fetchLite, registryIndex } from "./background.ts";
import { buildRor } from "./ror.ts";
import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { downloads, prepare, sha } from "./import.ts";

const endpoint = "https://osint.nulxlinux.com/api/feeds";
const audience = "https://osint.nulxlinux.com/feeds";
const minute = 60_000;
export type Requester = (url: string, init: RequestInit) => Promise<Response>;
type Job = { index: Index; attempts: Partial<Record<Feed, number>> };
type Operation =
  | { op: "reserve"; id: Feed }
  | { op: "backoff"; id: Feed; until: number }
  | { op: "put"; id: Feed; hash: string; body: string }
  | { op: "activate"; id: Feed; snapshot: Snapshot; previous: string | null };

async function boundedText(response: Response, limit: number) {
  if (!response.body) throw Error("Missing response");
  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let bytes = 0,
    text = "";
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > limit) {
      await reader.cancel();
      throw Error("Response exceeds limit");
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

export async function identity(request: Requester, env: NodeJS.ProcessEnv) {
  const url = new URL(env.ACTIONS_ID_TOKEN_REQUEST_URL ?? "");
  const credential = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (
    !credential ||
    url.protocol !== "https:" ||
    !url.hostname.endsWith(".actions.githubusercontent.com") ||
    url.username ||
    url.password ||
    url.port
  )
    throw Error("Runner identity unavailable");
  url.searchParams.set("audience", audience);
  const result = await request(url.href, {
    headers: { Authorization: "Bearer " + credential },
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  if (!result.ok) throw Error("Identity request failed");
  const { value } = JSON.parse(await boundedText(result, 32768));
  if (typeof value !== "string" || !/^[-\w]+\.[-\w]+\.[-\w]+$/.test(value))
    throw Error("Invalid runner identity");
  return value;
}

function client(request: Requester, token: () => Promise<string>) {
  // Only authenticated calls to the fixed publisher get an identity token.
  // Keep the short-lived token in memory for this invocation only.
  let expires = 0,
    pending: Promise<string>;
  return async (op?: Operation) => {
    if (Date.now() >= expires) {
      expires = Date.now() + 3 * minute;
      pending = token();
    }
    const headers = new Headers({ Authorization: "Bearer " + (await pending) });
    if (op) headers.set("Content-Type", "application/json");
    const result = await request(endpoint, {
      method: op ? "POST" : "GET",
      headers,
      body: op ? JSON.stringify(op) : undefined,
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    });
    if (op?.op === "reserve" && result.status === 429) return false;
    if (!result.ok) throw Error("Publisher request failed");
    const response = JSON.parse(await boundedText(result, op ? 65536 : 524288));
    if (op && response?.ok !== true) throw Error("Publisher did not confirm");
    return op ? true : response;
  };
}

function metadata(
  id: Feed,
  res: Response,
  prev: Snapshot | undefined,
  time: number,
  version: string,
  count: number,
  excluded: number,
  updated?: string,
) {
  const modified = res.headers.get("last-modified") || undefined;
  let etag = res.headers.get("etag") || undefined;
  if (modified && !(Date.parse(modified) < time + 5 * minute)) throw Error("Invalid modification time");
  if (etag && (etag.length > 256 || !/^(?:W\/)?"[\x21\x23-\x7e]*"$/.test(etag))) {
    // Some IPThreat archives supply a non-HTTP object identifier in this header.
    // Never echo it. A valid modification date is required for these feeds.
    if ((id !== "ipthreat" && id !== "phishing") || !modified) throw Error("Invalid ETag");
    etag = undefined;
  }
  const snapshot: Snapshot = {
    version,
    fetched: new Date(time).toISOString(),
    count,
    excluded,
    groupedPages: true,
    updated: updated ?? (modified && id !== "tweet" ? new Date(modified).toISOString() : undefined),
    modified,
    etag,
    shards: {},
  };
  if (prev?.updated && snapshot.updated && Date.parse(snapshot.updated) < Date.parse(prev.updated))
    throw Error("List date moved backward");
  if (prev && !allowsLargeDrop(id) && count < prev.count * 0.6) throw Error("Unexpected count drop");
  return snapshot;
}

async function communityArchive(res: Response) {
  const bytes = await compressed(res);
  const decoder = new TextDecoder("utf-8", { fatal: true });
  if (bytes[0] === 0x1f && bytes[1] === 0x8b)
    return decoder.decode(gunzipSync(bytes, { maxOutputLength: 24 * 1024 * 1024 }));
  // Node fetch transparently decompresses HTTP Content-Encoding: gzip.
  if (res.headers.get("content-encoding")?.toLowerCase() === "gzip") return decoder.decode(bytes);
  throw Error("Expected compressed list");
}
async function compressed(res: Response, limit = 24 * 1024 * 1024) {
  if (!res.body) throw Error("Missing network database");
  let bytes = 0;
  const parts: Uint8Array[] = [];
  for await (const chunk of res.body) {
    bytes += chunk.byteLength;
    if (bytes > limit) throw Error("Oversized network database");
    parts.push(chunk);
  }
  return Buffer.concat(parts);
}
// Zenodo's concept record points at the newest release. Only a numeric
// record on this same origin is an acceptable redirect. No search terms.
export async function rorIndex(request: Requester, prev: Snapshot | undefined, time: number) {
  const origin = "https://zenodo.org";
  const get = (path: string) =>
    request(origin + path, {
      headers: { "User-Agent": "Nulx OSINT / contact@nulxlinux.com" },
      redirect: "manual",
      signal: AbortSignal.timeout(90000),
    });
  let release = await get("/api/records/6347574");
  if ([301, 302, 303, 307, 308].includes(release.status)) {
    const url = new URL(release.headers.get("location") || "", origin);
    if (url.origin !== origin || !/^\/api\/records\/\d+$/.test(url.pathname))
      throw Error("Unknown catalog URL");
    release = await get(url.pathname);
  }
  if (release.status !== 200) throw Error("Catalog unavailable");
  const result = JSON.parse(await boundedText(release, 524288));
  const file = result.files?.[0];
  const day = result.metadata?.publication_date;
  if (
    result.files?.length !== 1 ||
    !Number.isSafeInteger(result.id) ||
    String(result.conceptrecid) !== "6347574" ||
    !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
    !(Date.parse(day) <= time) ||
    !/^v2\.\d+(?:\.\d+)?-\d{4}-\d{2}-\d{2}-ror-data\.zip$/.test(file.key) ||
    !/^md5:[a-f0-9]{32}$/.test(file.checksum) ||
    !Number.isSafeInteger(file.size) ||
    file.size < 1000000 ||
    file.size > 64 * 1024 * 1024
  )
    throw Error("Unexpected catalog metadata");
  const tag = '"' + file.checksum + '"';
  if (prev && prev.etag === tag)
    return {
      snapshot: { ...prev, fetched: new Date(time).toISOString() },
      uploads: new Map<string, string>(),
    };
  const response = await get("/api/records/" + result.id + "/files/" + file.key + "/content");
  if (response.status !== 200) throw Error("Directory unavailable");
  const data = await compressed(response, 64 * 1024 * 1024);
  if (data.length !== file.size || "md5:" + createHash("md5").update(data).digest("hex") !== file.checksum)
    throw Error("Directory checksum mismatch");
  const { count, excluded, shards, uploads } = buildRor(data);
  if (count < 30000 || Object.keys(shards).length !== 256) throw Error("Directory incomplete");
  const snapshot = metadata(
    "ror",
    new Response(),
    prev,
    time,
    createHash("sha256").update(data).digest("hex"),
    count,
    excluded,
    day,
  );
  snapshot.shards = shards;
  snapshot.etag = tag;
  return { snapshot, uploads };
}
async function networkIndex(res: Response, prev: Snapshot | undefined, time: number) {
  const gzip = await compressed(res);
  const { count, excluded, shards, uploads } = buildNetwork(gzip);
  const version = createHash("sha256").update(gzip).digest("hex");
  const snapshot = metadata("network", res, prev, time, version, count, excluded);
  snapshot.shards = shards;
  if (count < 300000 || JSON.stringify(snapshot).length > 42000) throw Error("Network index incomplete");
  return { snapshot, uploads };
}

function build(id: StandardFeed, body: string, res: Response, prev: Snapshot | undefined, time: number) {
  const { shards, updated, count, excluded, samples } = prepare(id, body, time);
  const snapshot = metadata(id, res, prev, time, sha(body), count, excluded, updated);
  const uploads = new Map<string, string>();
  for (const [prefix, values] of shards) {
    const encoded = JSON.stringify(values);
    if (Buffer.byteLength(encoded) > 1024 * 1024) throw Error("Oversize partition");
    const hash = sha(encoded);
    snapshot.shards[prefix] = hash;
    uploads.set(hash, encoded);
  }
  for (const sample of samples.values()) {
    const partition = shardId(id, sha(groupKey(sample)));
    const data = uploads.get(snapshot.shards[partition]);
    if (!data || !JSON.parse(data)[sha(sample.kind + "\0" + sample.value)]) throw Error("Read-back failed");
  }
  return { snapshot, uploads };
}

async function updateOne(
  id: Feed,
  state: Job,
  known: Set<string>,
  request: Requester,
  api: ReturnType<typeof client>,
) {
  if (!shouldRefresh(id, Date.now())) return "retired";
  const prev = state.index[id];
  const notBefore = state.attempts[id] ?? 0;
  const last = prev ? Date.parse(prev.fetched) : 0;
  if (!Number.isSafeInteger(notBefore) || !Number.isFinite(last)) throw Error("Invalid prior time");
  if (Date.now() < Math.max(notBefore, last + intervals[id] * minute)) return "deferred";
  if (!(await api({ op: "reserve", id }))) return "deferred";
  const time = Date.now();
  const headers = new Headers();
  if (id !== "cve" && id !== "nvd" && prev?.etag) headers.set("If-None-Match", prev.etag);
  else if (id !== "cve" && id !== "nvd" && prev?.modified) headers.set("If-Modified-Since", prev.modified);
  const previous = prev?.version ?? null;
  const publish = async ({ uploads, snapshot }: { uploads: Map<string, string>; snapshot: Snapshot }) => {
    const changed = [...uploads].filter(([hash]) => !known.has(hash));
    for (let i = 0; i < changed.length; i += 5) {
      const responses = await Promise.allSettled(
        changed.slice(i, i + 5).map(async ([hash, body]) => {
          await api({ op: "put", id, hash, body });
          known.add(hash);
        }),
      );
      if (responses.some((result) => result.status === "rejected")) throw Error("Partition upload failed");
    }
    await api({ op: "activate", id, snapshot, previous });
    return snapshot.version === previous ? "revalidated" : "activated";
  };
  if (id === "nvd") return publish(await fetchNvd(request, prev, time));
  if (id === "cve") return publish(await fetchCve(request, prev, time));
  if (id === "ror") return publish(await rorIndex(request, prev, time));
  if (id === "lite") return publish(await fetchLite(request, prev, time));
  if (id === "rdap") {
    const listing = await request("https://data.iana.org/rdap/dns.json", {
      redirect: "error",
      signal: AbortSignal.timeout(15000),
    });
    if (listing.status !== 200) throw Error("RDAP directory unavailable");
    return publish(registryIndex(await boundedText(listing, 1024 * 1024), prev, time));
  }
  const url = id === "network" ? "https://iptoasn.com/data/ip2asn-combined.tsv.gz" : downloads[id];
  const res = await request(url, {
    headers,
    redirect: "error",
    signal: AbortSignal.timeout(30000),
  });
  if (res.status === 429 || res.status === 503) {
    const delay = res.headers.get("retry-after") || "";
    const until = /^\d+$/.test(delay) ? Date.now() + Number(delay) * 1000 : Date.parse(delay);
    if (Number.isSafeInteger(until) && until > Date.now()) await api({ op: "backoff", id, until });
    throw Error("Provider temporarily limited requests");
  }
  if (res.status === 304 && prev && (prev.etag || prev.modified)) {
    await api({ op: "activate", id, previous, snapshot: { ...prev, fetched: new Date(time).toISOString() } });
    return "revalidated";
  }
  if (res.status !== 200 || res.headers.get("x-result-truncated") === "true")
    throw Error("Incomplete response");
  const { snapshot, uploads } =
    id === "network"
      ? await networkIndex(res, prev, time)
      : build(
          id,
          id === "ipthreat" || id === "phishing"
            ? await communityArchive(res)
            : await boundedText(res, 24 * 1024 * 1024),
          res,
          prev,
          time,
        );
  return publish({ uploads, snapshot });
}

export async function refresh(request: Requester, token: () => Promise<string>) {
  const api = client(request, token);
  const state: Job = await api();
  if (!state?.index || !state.attempts) throw Error("No publisher state");
  const known = new Set(Object.values(state.index).flatMap((snap) => Object.values(snap.shards)));
  const status: Partial<Record<Feed, string>> = {};
  for (const id of feeds) {
    try {
      status[id] = await updateOne(id, state, known, request, api);
    } catch {
      status[id] = "failed";
    }
  }
  return status;
}
