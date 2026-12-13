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
  async function post(items: Record<string, string>[], provider?: string) {
    const path = items.length === 1 ? "/api/search" : "/api/compare";
    const start = Date.now();
    const res = await fetch(origin + path, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(15000),
      headers: { origin, authorization: "Bearer " + token, "content-type": "application/json" },
      body: JSON.stringify({ id: start + "-" + randomUUID(), items, provider }),
    });
    if (!res.ok) throw Error("Search service unavailable");
    const payload = await res.json();
    if (payload.counted !== false || payload.outcomes?.length !== items.length)
      throw Error("Unexpected response");
    console.log("Signed index check", path, Date.now() - start, "ms");
    return payload.outcomes as {
      evidence: {
        source: string;
        live?: string;
        status: string;
        scope: string;
        network?: { asn: string };
        location?: { country: string };
        assessment?: { severity?: { score: number } };
        advisory?: { state: string; id: string };
        registry?: { suffix: string; provider: string };
      }[];
    }[];
  }
  const [kev] = await post([{ kind: "cve", value: "CVE-2021-44228" }]);
  if (!kev.evidence.some((e) => e.source === "CISA KEV" && e.scope === "Exact" && e.status === "match"))
    throw Error("Catalog check unavailable");
  if (
    !kev.evidence.some(
      (e) =>
        e.source === "CVE Program" && e.advisory?.state === "PUBLISHED" && e.advisory.id === "CVE-2021-44228",
    )
  )
    throw Error("CVE publication lookup unavailable");
  if (!kev.evidence.some((e) => e.source === "NIST NVD" && Number.isFinite(e.assessment?.severity?.score)))
    throw Error("NVD score unavailable");
  console.log("Published CVE record and NVD score confirmed.");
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
  const expected = [
    [
      "TweetFeed",
      "Feodo Tracker",
      "Infoblox Threat Intel",
      "IPtoASN",
      "IPinfo Lite",
      "OffSeq Mirage · IPv4",
      "2Workly · IP",
      "IPThreat",
    ],
    ...Array.from({ length: 2 }, () => [
      "TweetFeed",
      "CERT Polska",
      "Infoblox Threat Intel",
      "2Workly · Domains",
      "OffSeq Mirage · URLs",
      "IPThreat Phishing",
      "Research Organization Registry",
      "Registry RDAP",
    ]),
    ["TweetFeed", "Aprensec", "2Workly · Hashes", "OffSeq Mirage · SHA-256"],
  ];
  for (const [i, outcome] of others.entries()) {
    if (
      !expected[i].every((name) =>
        outcome.evidence.some((e) => e.source === name && e.status !== "unavailable"),
      )
    )
      throw Error("Incomplete source checks");
  }
  if (!others[0].evidence.some((e) => e.scope === "Network" && e.network?.asn))
    throw Error("Network context missing");
  if (!others[0].evidence.some((e) => e.location?.country)) throw Error("IP country missing");
  if (
    !others
      .slice(1, 3)
      .every((o) => o.evidence.some((e) => e.registry?.suffix === "org" && e.registry.provider))
  )
    throw Error("Registry context missing");
  console.log(
    "Verified feed checks for IPv4, domain, URL and SHA-256:",
    others.map((o) => new Set(o.evidence.map((e) => e.source)).size).join(", "),
  );
  console.log("Current checks available for IP, domain, URL and SHA-256. Exact KEV match confirmed.");
  if (process.env.GITHUB_EVENT_NAME === "workflow_dispatch" && process.env.VERIFY_DIRECT === "true") {
    let ok = true;
    for (const [kind, value] of [
      ["cve", "CVE-2021-44228"],
      ["ip", "8.8.8.8"],
      ["domain", "ror.org"],
      ["hash", sha256("public feed health check")],
    ]) {
      const [result] = await post([{ kind, value }], kind);
      const required =
        kind === "ip"
          ? ["IP Trust Check", "URLhaus", "ThreatFox"]
          : kind === "domain"
            ? ["Research Organization Registry", "URLhaus", "ThreatFox"]
            : kind === "hash"
              ? ["CIRCL hashlookup", "YARAify", "MalwareBazaar", "ThreatFox"]
              : ["CVE Program"];
      for (const name of required) {
        const row = result.evidence.find((e) => e.source === name && e.live);
        const status = ["match", "miss", "unavailable", "quota"].find((s) => s === row?.status) ?? "unknown";
        const live =
          ["checked", "limited", "failed", "skipped", "different"].find((s) => s === row?.live) ?? "missing";
        console.log("Direct provider", kind, name, live, status);
        if (
          live !== "checked" ||
          !(status === "match" || (status === "miss" && name !== "CVE Program" && name !== "IP Trust Check"))
        )
          ok = false;
      }
    }
    if (!ok) throw Error("One or more direct providers could not be verified");
  }
}
