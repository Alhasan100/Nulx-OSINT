"""Read a single bounded ROR v2 CSV from a ZIP on stdin. Never extract files."""

import csv
import io
import json
import re
import sys
import zipfile


MIB = 1024 * 1024
COLUMNS = (
    "id",
    "status",
    "names.types.ror_display",
    "locations.geonames_details.country_code",
    "types",
    "domains",
    "links.type.website",
)


def directory():
    payload = sys.stdin.buffer.read(64 * MIB + 1)
    if len(payload) > 64 * MIB:
        raise ValueError
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        files = archive.infolist()
        csv_files = [file for file in files if file.filename.lower().endswith(".csv")]
        if len(files) > 8 or len(csv_files) != 1:
            raise ValueError
        member = csv_files[0]
        if (
            not re.fullmatch(r"v2\.\d+-\d{4}-\d{2}-\d{2}-ror-data\.csv", member.filename)
            or member.flag_bits & 1
            or member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
            or not 1 <= member.file_size <= 96 * MIB
            or member.file_size > 100 * member.compress_size
        ):
            raise ValueError
        # zipfile verifies the member CRC at EOF. Ignore the much larger JSON.
        with archive.open(member) as stream:
            reader = csv.reader(io.TextIOWrapper(stream, encoding="utf-8-sig", errors="strict", newline=""), strict=True)
            csv.field_size_limit(65536)
            fields = next(reader)
            if len(fields) > 96 or len(set(fields)) != len(fields):
                raise ValueError
            positions = [fields.index(name) for name in COLUMNS]
            for number, row in enumerate(reader, 1):
                if number > 250000 or len(row) != len(fields):
                    raise ValueError
                entry = [row[i].strip() for i in positions]
                if any(len(value) > 8192 for value in entry):
                    raise ValueError
                sys.stdout.buffer.write((json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))


try:
    directory()
except Exception:
    # Do not echo provider data or exception contents into public job logs.
    sys.exit(1)
