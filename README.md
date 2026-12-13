# OSINT Search

[Open OSINT Search](https://osint.nulxlinux.com/) · [Decoder](https://osint.nulxlinux.com/decoder) · [Sources](https://osint.nulxlinux.com/sources) · [Privacy](https://osint.nulxlinux.com/privacy)

OSINT Search helps analysts check an indicator from an alert against existing public reports. It does not visit the submitted address. You can compare up to five indicators, inspect timestamps and coverage, and copy a case summary. No account is required.

![Desktop search workspace](images/search.png)

## Checking an alert

Paste a public IP address, domain, HTTP or HTTPS URL, file digest, certificate fingerprint or exact CVE ID. Check the detected type and press Enter. Use Ctrl+K or Cmd+K to return to the search field.

- **Live + index** is the default for single searches in the main field. The form names the recipients before submission. For a URL, direct providers receive only its registrable domain or literal IP. Providers may log queries. Local file checks, batch review and Decoder selections never trigger direct calls.
- **Platform index only** sends the selected indicator to this site. A URL is represented by its digest, hostname and registrable domain where available. A digest can still be sensitive.
- **Local only** keeps the check in the browser. Use it for internal values, confidential data and local parsing. Files and email headers stay on the device.
- **Analyze multiple** extracts candidates locally. Review the selection before comparing.
- **Decoder** supports Base64 and Base64url, Base32, hex, binary, URL and form encoding, HTML entities, Unicode and JSON escapes, MIME, Quoted-Printable and domain names. Each layer requires a separate action. The loaded decoder works offline.

![Two-step decoding example](images/decoder.png)

## Analyst guides

[IP address abuse check](https://osint.nulxlinux.com/ip-address-check) · [Phishing URL check](https://osint.nulxlinux.com/url-check) · [Domain reputation](https://osint.nulxlinux.com/domain-lookup) · [File hash lookup](https://osint.nulxlinux.com/file-hash-lookup) · [CVE and patch guidance](https://osint.nulxlinux.com/cve-lookup)

Cloudflare Turnstile checks the browser on entry to Search and Decoder. A security cookie lasts 30 minutes. There is no user login. The [privacy page](https://osint.nulxlinux.com/privacy) explains what is shared.

## Reading the evidence

The IP heading shows a plain-text address. **Copy IP** keeps the original notation. **Copy defanged** inserts brackets around dots to reduce accidental clicks in tickets and chat. The network panel shows the organization announcing the network, its country and its autonomous system number, even when there are no reports. This information cannot identify the subscriber or their location.

Domain results can include a listed organization, country, type and ROR identifier. A listing shows an association with a domain or website. It cannot verify a registrant or the safety of an individual page. Suffixes do not prove the location of a service.

The chart counts each applicable feed once. Select a row to jump to its evidence. Network and organization information is separate from threat matches. Stale data does not raise the verdict.

**Phishing review** distinguishes the exact URL from a hostname, parent domain or another reported page. Email headers stay local. The review compares sender and reply domains and highlights reported authentication failures. Confirm pasted results at your mail gateway. Neither a link nor an attachment is opened.

Read the source name, scope, timestamp and limitations. A report for another page on a shared host is context. **No threat report found** means that particular source has no relevant report in its current snapshot. A directory can still list an organization. Neither finding guarantees safety. A checksum comparison establishes whether two digests agree. It does not establish a publisher's identity.

The public statistics count accepted lookups. They do not publish search terms, individual histories or profiles. Private cases and direct provider submissions are disabled. The IP reporting tool creates a local draft.

**Searches on this platform** shows delayed daily totals for a public IP address or domain. Today and yesterday are omitted. Counts below ten are hidden and larger counts are rounded down to multiples of five. A dash means hidden or unavailable. Counts include repeats. Trend totals use keyed identifiers and expire after nine UTC days during scheduled cleanup. Local checks are excluded.

**Abuse reports** summarizes the available categories and times. TweetFeed post counts require a distinct post identifier and refer only to the exact indicator in the seven-day snapshot. The chart uses up to 30 dated posts. It does not expose authors or reproduce comments. A submission count does not establish how many people reported an indicator.

## Live providers

The service can request network context from IP Trust Check, organization records from ROR, published records from the CVE Program and known-file context from CIRCL hashlookup. Existing abuse.ch records can be checked with URLhaus, ThreatFox, MalwareBazaar and YARAify. The first three are display-only and are omitted from exports, which recalculate their own verdict. No files are submitted or retrieved. An AbuseIPDB link opens separately at the analyst's request.

A CVE report distinguishes published and rejected records, CVSS severity, known exploitation status and vendor update guidance. Confirm the affected build with the vendor. A published proof-of-concept status describes a report and includes no exploit code.

## Open feed updater

This repository contains the public guide and the scheduled updater. The web application and its operational configuration are maintained separately. The updater has no access to analyst searches, reports or account credentials.

The [workflow](.github/workflows/refresh.yml) is scheduled every five minutes and checks which feeds are due. Signed checks confirm catalog coverage after each run and are excluded from public search statistics. A separate [monthly inventory](COVERAGE.md) summarizes published source counts and retrieval dates. Each source has its own minimum interval. GitHub may delay runs. A missed or invalid update leaves the last accepted snapshot in place. The site marks old data and excludes it from current verdicts. The [live source list](https://osint.nulxlinux.com/sources) shows the last successful retrieval and coverage for each feed.

| Source | Coverage and reuse |
| --- | --- |
| [TweetFeed](https://tweetfeed.live/feeds/) | Community reports for IPs, domains, URLs, MD5 and SHA-256. CC0. |
| [CERT Polska](https://cert.pl/en/warning-list/) | Active phishing domains focused on Poland. Subdomains inherit a listing. Warning List usage policy. |
| [Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) and [SSLBL](https://sslbl.abuse.ch/) | Recommended botnet IP list and SHA-1 certificate fingerprints. [abuse.ch terms](https://abuse.ch/terms-of-use/), section 3.4. Old snapshots are historical. |
| [Infoblox Threat Intel](https://github.com/infobloxopen/threat-intelligence/tree/main/indicators) | Campaign indicators by Infoblox under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Selected fields are normalized, deduplicated and partitioned by digest. |
| [CVE Program](https://github.com/CVEProject/cvelistV5) | Publication records, affected versions and vendor advisories. [MITRE terms](https://www.cve.org/Legal/TermsOfUse). Hourly checks. |
| [NIST NVD](https://nvd.nist.gov/vuln/data-feeds) | CVSS metrics and weakness identifiers. Daily checks. NIST does not endorse this service. |
| [CISA KEV](https://github.com/cisagov/kev-data) | Exact CVE catalog entries, dates and recommended actions. CC0. |
| [IPinfo Lite](https://ipinfo.io/lite) | Estimated IP country, network and ASN via the [NetworkCats daily mirror](https://github.com/NetworkCats/IPinfoLite-Download). Normalized and compressed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). |
| [IANA RDAP directory](https://www.iana.org/assignments/rdap-dns/) | HTTPS service hostname for each listed suffix. Individual registrations are never requested. |
| [IPtoASN](https://iptoasn.com/) | IPv4 and IPv6 network context. PDDL 1.0. |
| [Research Organization Registry](https://ror.readme.io/docs/data-dump) | Active organizations with a unique domain or website. CC0. The updater checks the latest [release](https://doi.org/10.5281/zenodo.6347574) daily. |
| [IPThreat](https://ipthreat.net/) and [IPThreat Phishing](https://ipthreat.net/listsphishing) | Data from IPThreat. Exact IPs at level 90 or above and reported URLs including unconfirmed submissions. Normalized and filtered under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). [Attribution terms](https://ipthreat.net/license). |
| [Mirage Feed by OffSeq Mirage](https://github.com/offseq/mirage-feed) | IPv4, URL and SHA-256 feeds under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Normalized and filtered. Publication is delayed by 24 hours. |
| [Aprensec](https://www.aprensec.com/docs/threat-data) | Publisher's own file digest list. CC0. |
| [2Workly](https://2workly.com/feeds) | IPs, domains and file digests from published reports. CC0. |

Only the designated public repository on the main branch is eligible for either job. The workflows use standard GitHub-hosted Linux runners without artifact uploads or dependency caching. The refresh can also be dispatched by the site's scheduler. All runs share the same per-source time limits. Updates require no visitor action and do not send search terms to providers.

To test the updater offline after installing its locked dependencies, use Node.js 24 and Python 3 (standard library only), run `npm ci --ignore-scripts` and then `npm test`. Publishing is restricted to the designated workflow on the main branch. The updater uses a short-lived GitHub identity. No long-lived Cloudflare credentials are needed in GitHub.

## Contact

[Alhasan Al-Hmondi on LinkedIn](https://www.linkedin.com/in/alhasan-alhmondi/) · [contact@nulxlinux.com](mailto:contact@nulxlinux.com)

For disputed reports, contact the original provider. Please do not post case data, confidential indicators or personal information in public issues.
