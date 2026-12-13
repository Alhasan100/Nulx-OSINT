import { createHash, randomUUID } from "node:crypto";
import { identity } from "./refresh.ts";

const origin = "https://osint.nulxlinux.com";
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/** Check public availability and exact catalog coverage without creating analyst searches. */
export async function checkPublishedIndex() {
  const token = await identity(fetch, process.env);
  const get = async (path: string) => {
    const response = await fetch(origin + path, { redirect: "error", signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw Error("Page unavailable");
    const text = await response.text();
    if (!text.includes('<html lang="en"')) throw Error("Unexpected public response");
    const edge = response.headers.get("cf-ray")?.split("-").at(-1);
    console.log("English page", path, "edge", /^[A-Z]{3}$/.test(edge ?? "") ? edge : "unknown");
  };
  await get("/");
  await get("/decoder");
  async function post(items: Record<string, string>[]) {
    const path = items.length === 1 ? "/api/search" : "/api/compare";
    const start = Date.now();
    const res = await fetch(origin + path, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: { origin, authorization: "Bearer " + token, "content-type": "application/json" },
      body: JSON.stringify({ id: start + "-" + randomUUID(), items }),
    });
    if (!res.ok) throw Error("Search service unavailable");
    const payload = await res.json();
    if (payload.counted !== false || payload.outcomes?.length !== items.length)
      throw Error("Unexpected response");
    console.log("Signed index check", path, Date.now() - start, "ms");
    return payload.outcomes as { evidence: { source: string; status: string; scope: string }[] }[];
  }
  const [kev] = await post([{ kind: "cve", value: "CVE-2021-44228" }]);
  if (!kev.evidence.some((e) => e.source === "CISA KEV" && e.scope === "Exact" && e.status === "match"))
    throw Error("Catalog check unavailable");
  const others = await post([
    { kind: "ip", value: "1.1.1.1" },
    { kind: "domain", value: "iana.org" },
    {
      kind: "url",
      host: "www.iana.org",
      domain: "iana.org",
      value: sha256("https://www.iana.org/domains/reserved"),
    },
    { kind: "hash", value: sha256("public feed health check") },
  ]);
  if (
    others.some((x) => !x.evidence.some((e) => e.scope === "Exact" && ["match", "miss"].includes(e.status)))
  )
    throw Error("Missing current coverage");
  console.log("Current checks available for IP, domain, URL and SHA-256. Exact KEV match confirmed.");
}
