"""Reduce official CVE List v5 releases to defensive, structured patch context.

The caller must discard the entire stream on a nonzero exit. Nothing from the
archive is extracted, executed, fetched, or copied into diagnostic messages.
"""

import datetime
import io
import json
import os
import re
import shutil
import stat
import sys
import zipfile


MIB = 1024 * 1024
CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
CVE = re.compile(r"CVE-([0-9]{4})-([0-9]{4,19})")
NAME = re.compile(r"[\w .()+,&/'®™-]+")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,30}")
EMPTY = {"n/a", "na", "not applicable", "unspecified", "unknown", "none", "null", "various"}
UNSAFE = re.compile(r"(?i)\b(?:exploit\w*|poc|payload|proof.of.concept|github|javascript|https?|www)\b")
BULLETIN = re.compile(
    r"https://(?:"
    r"(?:msrc\.microsoft\.com/update-guide/vulnerability/|access\.redhat\.com/security/cve/|"
    r"www\.suse\.com/security/cve/)(?P<cve>CVE-[0-9]{4}-[0-9]{4,19})|"
    r"access\.redhat\.com/errata/RHSA-[0-9]{4}:[0-9]{3,8}|"
    r"(?:sec\.cloudapps|tools)\.cisco\.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-[A-Za-z0-9-]{3,100}|"
    r"www\.mozilla\.org/(?:en-US/)?security/advisories/mfsa[0-9]{4}-[0-9]{1,4}|"
    r"support\.apple\.com/(?:en-us/)?(?:HT)?[0-9]{5,8}|"
    r"ubuntu\.com/security/notices/USN-[0-9]{1,7}-[0-9]{1,3}|"
    r"www\.debian\.org/security/[0-9]{4}/dsa-[0-9]{1,7}"
    r")/?"
)


def objects(value, limit=128):
    if isinstance(value, list):
        for item in value[:limit]:
            if isinstance(item, dict):
                yield item


def day(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.+-]{5,32}Z?)?", value):
        try:
            return datetime.datetime.fromisoformat(value.removesuffix("Z")).date().isoformat()
        except ValueError:
            pass


def name(value, limit):
    if isinstance(value, str) and len(value) <= limit and NAME.fullmatch(value):
        value = " ".join(value.split())
        if value.casefold() not in EMPTY and any(c.isalnum() for c in value) and not UNSAFE.search(value):
            return value


def version(value):
    if (isinstance(value, str) and VERSION.fullmatch(value) and re.search("[0-9]", value)
            and not UNSAFE.search(value) and not re.search(r"(?i)(?:^|\.)x$", value)):
        return value


def numeric(value):
    if value and re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
        return tuple(map(int, value.split(".")))


def versions(row):
    """Only an explicit change from affected to unaffected can mark a fix."""
    if row.get("status") != "affected":
        return None, None
    start = version(row.get("version"))
    if not start and row.get("version") != "*":
        return None, None
    bounds = [field for field in ("lessThan", "lessThanOrEqual") if field in row]
    if len(bounds) > 1:
        return None, None
    end = version(row[bounds[0]]) if bounds else None
    changes = row.get("changes", [])
    if changes != []:
        if not isinstance(changes, list) or len(changes) != 1 or not isinstance(changes[0], dict):
            return None, None
        change = changes[0]
        at = version(change.get("at"))
        # Be conservative about branches, ambiguous intervals and custom version order.
        if (change.get("status") != "unaffected" or not numeric(start) or not numeric(at)
                or numeric(start) >= numeric(at) or (bounds and row[bounds[0]] != "*"
                and (not numeric(end) or numeric(at) >= numeric(end)))):
            return None, None
        return f"{start} to before {at}", at
    if not bounds:
        return start, None
    if not end:
        return None, None
    if bounds[0] == "lessThan":
        return (f"{start} to before {end}" if start else f"Before {end}"), None
    return (f"{start} through {end}" if start else f"Through {end}"), None


def products(cna):
    found = {}
    for row in objects(cna.get("affected")):
        vendor, product = name(row.get("vendor"), 80), name(row.get("product"), 100)
        if not vendor or not product:
            continue
        key = vendor.casefold(), product.casefold()
        if key not in found and len(found) == 5:
            continue
        item = found.setdefault(key, {"vendor": vendor, "product": product})
        for entry in objects(row.get("versions")):
            affected, fixed = versions(entry)
            if not affected:
                continue
            used = len(item.get("affected", [])) + len(item.get("fixed", []))
            if used + 1 + bool(fixed) > 5:
                continue
            if affected not in item.setdefault("affected", []):
                item["affected"].append(affected)
            if fixed and fixed not in item.setdefault("fixed", []):
                item["fixed"].append(fixed)
    return list(found.values())


def severity(cna):
    metrics = list(objects(cna.get("metrics"), 32))
    for number in ("4.0", "3.1", "3.0", "2.0"):
        field = "cvssV" + number.replace(".", "_")
        for metric in metrics:
            data = metric.get(field)
            if isinstance(data, dict) and data.get("version") == number:
                score = data.get("baseScore")
                if type(score) in (float, int) and 0 <= score <= 10 and score == round(score, 1):
                    return {"score": score, "version": number}


def weakness(cna):
    for group in objects(cna.get("problemTypes"), 32):
        for entry in objects(group.get("descriptions"), 16):
            code = entry.get("cweId")
            if isinstance(code, str) and re.fullmatch(r"CWE-[1-9][0-9]{0,6}", code):
                return code


def advisories(cna, identifier):
    urls = []
    for link in objects(cna.get("references")):
        tags, url = link.get("tags"), link.get("url")
        if (not isinstance(tags, list) or not tags or len(tags) > 8
                or not all(tag in ("vendor-advisory", "patch", "release-notes") for tag in tags)
                or not any(tag in ("vendor-advisory", "patch") for tag in tags)
                or not isinstance(url, str) or len(url) > 240 or UNSAFE.search(url[8:].removeprefix("www."))):
            continue
        match = BULLETIN.fullmatch(url)
        if (match and match["cve"] in (None, identifier)
                and not any(existing.rstrip("/") == url.rstrip("/") for existing in urls)):
            urls.append(url)
            if len(urls) == 2:
                break
    return urls


def ssvc(containers, identifier):
    for adp in objects(containers.get("adp"), 32):
        source = adp.get("providerMetadata")
        if not isinstance(source, dict) or source.get("orgId") != CISA_ADP or source.get("shortName") != "CISA-ADP":
            continue
        for metric in objects(adp.get("metrics"), 32):
            other = metric.get("other")
            if not isinstance(other, dict) or other.get("type") != "ssvc":
                continue
            data = other.get("content")
            if not isinstance(data, dict) or data.get("id") != identifier:
                continue
            status = [o["Exploitation"] for o in objects(data.get("options"), 16) if "Exploitation" in o]
            if len(status) == 1 and status[0] in ("none", "poc", "active"):
                result = {"status": status[0]}
                if date := day(data.get("timestamp")):
                    result["date"] = date
                return result


def normalize(record, identifier):
    meta = record["cveMetadata"]
    if (record.get("dataType") != "CVE_RECORD" or not re.fullmatch(r"5\.[0-9]{1,2}(?:\.[0-9]{1,2})?", record["dataVersion"])
            or meta["cveId"] != identifier or meta["state"] not in ("PUBLISHED", "REJECTED")):
        raise ValueError
    row = {"id": identifier, "state": meta["state"]}
    if date := day(meta.get("datePublished")):
        row["published"] = date
    if date := day(meta.get("dateUpdated")):
        row["updated"] = date
    if assigner := name(meta.get("assignerShortName"), 64):
        row["assigner"] = assigner
    if meta["state"] == "PUBLISHED":
        containers = record["containers"]
        cna = containers["cna"]
        for key, value in (("products", products(cna)), ("severity", severity(cna)), ("weakness", weakness(cna)),
                           ("advisories", advisories(cna, identifier)), ("ssvc", ssvc(containers, identifier))):
            if value:
                row[key] = value
    return row


def validate(entry, maximum):
    kind = stat.S_IFMT(entry.external_attr >> 16)
    if (entry.orig_filename != entry.filename or entry.flag_bits & 1
            or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or kind not in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG)
            or entry.file_size > maximum or entry.file_size > 512 * entry.compress_size):
        raise ValueError


def stream(source, baseline, nested=False):
    with zipfile.ZipFile(source) as archive:
        entries = archive.infolist()
        if baseline and not nested and len(entries) == 1 and entries[0].filename == "cves.zip":
            validate(entries[0], 1024 * MIB)
            with archive.open(entries[0]) as member, io.BytesIO() as data:
                shutil.copyfileobj(member, data, MIB)
                stream(data, True, True)
            return
        if (len(entries) > (700000 if baseline else 50000)
                or sum(item.file_size for item in entries) > (8192 if baseline else 512) * MIB):
            raise ValueError
        seen = set()
        metadata = set()
        for item in entries:
            path = item.filename
            validate(item, 32 * MIB)
            if item.is_dir() and not item.file_size and re.fullmatch(r"(?:cves/(?:[0-9]{4}/(?:[0-9]{1,16}xxx/)?)?|deltaCves/)", path):
                continue
            if path in ("cves/delta.json", "cves/deltaLog.json", "deltaCves/delta.json") and path not in metadata:
                metadata.add(path)
                continue
            identifier = path.rsplit("/", 1)[-1].removesuffix(".json")
            match = CVE.fullmatch(identifier)
            if not match or identifier in seen or not 1 <= item.file_size <= 8 * MIB:
                raise ValueError
            prefix = f"cves/{match[1]}/{match[2][:-3]}xxx/" if baseline else "deltaCves/"
            if path != prefix + identifier + ".json":
                raise ValueError
            seen.add(identifier)
            data = json.loads(archive.read(item).decode("utf-8-sig"))
            row = normalize(data, identifier)
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
            if len(line) >= 8192:
                raise ValueError
            sys.stdout.buffer.write(line + b"\n")
        if not seen and (baseline or "deltaCves/delta.json" not in metadata):
            raise ValueError


if __name__ == "__main__":
    try:
        _, filename, mode = sys.argv
        if mode not in ("cve", "delta") or not os.path.isfile(filename):
            raise ValueError
        with open(filename, "rb") as source:
            if not 22 <= os.fstat(source.fileno()).st_size <= (1024 if mode == "cve" else 128) * MIB:
                raise ValueError
            stream(source, mode == "cve")
    except Exception:
        sys.exit(1)
