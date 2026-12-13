"""Stream the IPinfo Lite CSV into compact, independently readable partitions."""

import base64
import csv
import json
import io
import re
import sys
from socket import AF_INET, AF_INET6, inet_pton


HEADER = ["network", "country", "country_code", "continent", "continent_code", "asn", "as_name", "as_domain"]
COUNTRY = re.compile(r"[A-Z]{2}")
ASN = re.compile(r"AS(0|[1-9][0-9]{0,9})")
PREFIX = re.compile(r"0|[1-9][0-9]{0,2}")
GAP = b"\xff\xff"
MAX_BYTES = 496000


class Encoder:
    def __init__(self, family):
        self.family = family
        self.size = 4 if family == 4 else 16
        self.maximum = (1 << (8 * self.size)) - 1
        self.previous_end = -1
        self.previous_label = None
        self.count = 0
        self.parts = 0
        self.reset()

    def reset(self):
        self.data = bytearray()
        self.rows = 0
        self.labels = []
        self.indices = {}
        self.labels_size = 0

    def flush(self):
        if not self.data:
            return
        key = b"n" + str(self.family).encode() + self.data[:self.size].hex().encode()
        payload = (b'{"v":' + str(self.family).encode() + b',"data":"' + base64.b64encode(self.data)
                   + b'","labels":[' + b",".join(self.labels) + b"]}")
        if len(payload) > MAX_BYTES or self.rows > 60000 or self.parts >= 430:
            raise ValueError("Invalid partition size")
        # A compact line protocol avoids re-encoding UTF-8 in the parent.
        sys.stdout.buffer.write(key + b" " + payload + b"\n")
        self.parts += 1
        self.reset()

    def gap(self):
        self.data.extend((self.previous_end + 1).to_bytes(self.size, "big"))
        self.data.extend(GAP)
        self.rows += 1

    def add(self, low, high, label):
        if low <= self.previous_end or high < low or high > self.maximum:
            raise ValueError("Unordered or overlapping addresses")
        if self.previous_label is not None:
            if low > self.previous_end + 1:
                # The gap marker belongs in the preceding partition, even if
                # the next range starts a new partition.
                self.gap()
            elif label == self.previous_label:
                self.previous_end = high
                return

        # Reserve enough room for both this row and a possible trailing gap.
        # Prefer natural address boundaries to keep later partition hashes stable.
        size = 4 * ((len(self.data) + 2 * (self.size + 2) + 2) // 3) + self.labels_size + 64
        boundary = low & (0xFFFF if self.family == 4 else (1 << 96) - 1) == 0
        if self.rows >= 59998 or size > MAX_BYTES - 2048 or (size > 380000 and boundary):
            self.flush()
        index = self.indices.get(label)
        if index is None:
            index = len(self.labels)
            encoded = json.dumps(label, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if index >= 65535 or len(encoded) > 2048:
                raise ValueError("Invalid network label")
            self.indices[label] = index
            self.labels.append(encoded)
            self.labels_size += len(encoded) + 1
        self.data.extend(low.to_bytes(self.size, "big"))
        self.data.extend(index.to_bytes(2, "big"))
        self.rows += 1
        self.count += 1
        self.previous_end = high
        self.previous_label = label

    def finish(self):
        if not self.count:
            raise ValueError("Missing address family")
        if self.previous_end < self.maximum:
            self.gap()
        self.flush()


def build():
    csv.field_size_limit(4096)
    stream = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8-sig", errors="strict", newline="")
    reader = csv.reader(stream, strict=True)
    if next(reader) != HEADER:
        raise ValueError("Unexpected Lite header")
    v4, v6 = Encoder(4), Encoder(6)
    for number, row in enumerate(reader, 1):
        if number > 6000000 or len(row) != 8:
            raise ValueError("Invalid Lite row")
        network, _, country, _, _, asn, name, _ = row
        if len(network) > 49 or len(name) > 512 or (country and not COUNTRY.fullmatch(country)):
            raise ValueError("Invalid Lite fields")
        if asn and not ASN.fullmatch(asn):
            raise ValueError("Invalid ASN")
        number_asn = int(asn[2:]) if asn else 0
        if number_asn > 4294967295 or (not country and not number_asn):
            raise ValueError("Missing network metadata")
        # Unassigned AS numbers retain the supplied country without inventing
        # an operator. Country names, continents and AS domains are discarded.
        if "\x00" in name:
            raise ValueError("Invalid operator name")
        # Some labels contain directional formatting marks. Remove those
        # before display and normalize whitespace without replacing letters.
        if not name.isprintable():
            name = "".join(c for c in name if c.isprintable() or c.isspace())
        name = " ".join(name.split()) if number_asn else ""
        address, separator, prefix = network.partition("/")
        if separator and not PREFIX.fullmatch(prefix):
            raise ValueError("Invalid prefix")
        encoder = v6 if ":" in address else v4
        # inet_pton is local, strict numeric conversion. No DNS or socket I/O.
        low = int.from_bytes(inet_pton(AF_INET6 if encoder is v6 else AF_INET, address), "big")
        host_bits = 8 * encoder.size - int(prefix) if separator else 0
        if host_bits < 0:
            raise ValueError("Invalid prefix length")
        mask = (1 << host_bits) - 1
        if low & mask:
            raise ValueError("Noncanonical network")
        encoder.add(low, low + mask, (country, number_asn, name))
    v4.finish()
    v6.finish()
    # Gaps are boundaries, not excluded source records. Invalid input fails
    # the whole import instead of silently omitting ranges.
    sys.stdout.buffer.write(f"total {v4.count + v6.count} 0\n".encode())


try:
    build()
except Exception:
    # Never echo third-party input, parser exceptions or environment details.
    sys.exit(1)
