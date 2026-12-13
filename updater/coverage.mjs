import { writeFile } from "node:fs/promises";

// The public catalog contains no search statistics or individual queries.
const response = await fetch("https://osint.nulxlinux.com/api/sources", {
  redirect: "error",
  signal: AbortSignal.timeout(15000),
});
if (!response.ok) throw Error("Catalog unavailable");
const sources = await response.json();
const title = "Monthly source inventory";
const rows = [
  "# " + title,
  "",
  "Snapshot taken on " +
    new Date().toISOString().slice(0, 10) +
    " UTC. The [live catalog](https://osint.nulxlinux.com/sources) shows current availability. Counts describe indexed records, including historical records. They do not measure searches or confirmed incidents.",
  "",
  "| Source | Indexed records | Last checked (UTC) | Snapshot status |",
  "| --- | ---: | --- | --- |",
];
for (const name of [
  "TweetFeed",
  "CERT Polska",
  "Feodo Tracker",
  "SSLBL",
  "Infoblox Threat Intel",
  "CISA KEV",
  "CVE Program",
  "NIST NVD",
  "IPtoASN",
  "IPinfo Lite",
  "Registry RDAP",
  "Research Organization Registry",
  "OffSeq Mirage · IPv4",
  "OffSeq Mirage · URLs",
  "OffSeq Mirage · SHA-256",
  "Aprensec",
  "2Workly · IP",
  "2Workly · Domains",
  "2Workly · Hashes",
  "IPThreat",
  "IPThreat Phishing",
]) {
  const row = sources.find((item) => item.name === name);
  if (!row || !Number.isSafeInteger(row.count) || row.count < 0) throw Error("Incomplete catalog");
  const time = new Date(row.fetched).toISOString().slice(0, 16).replace("T", " ");
  rows.push(
    "| " +
      name +
      " | " +
      row.count.toLocaleString("en-US") +
      " | " +
      time +
      " | " +
      (row.active ? "Current" : "Stale") +
      " |",
  );
}
rows.push("", "See the [source credits and licenses](README.md#open-feed-updater).", "");
await writeFile("COVERAGE.md", rows.join("\n"));
