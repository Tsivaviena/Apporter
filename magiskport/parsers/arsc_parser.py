from __future__ import annotations

import struct
from typing import List

RES_TABLE_TYPE = 0x0002
RES_TABLE_PACKAGE_TYPE = 0x0200


def parse_arsc_packages(data: bytes) -> List[str]:
    """Extract declared/referenced package names from an APK's resources.arsc table."""
    packages: List[str] = []
    if len(data) < 12:
        return packages

    res_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if res_type != RES_TABLE_TYPE:
        return packages

    pos = header_size
    limit = min(len(data), total_size if total_size >= header_size else len(data))

    while pos + 8 <= limit:
        chunk_type, _chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break
        if chunk_type == RES_TABLE_PACKAGE_TYPE and pos + 268 <= limit:
            # struct ResTable_package: header(8) + id(4) + name[128] (UTF-16LE = 256 bytes)
            name_bytes = data[pos + 12 : pos + 268]
            raw = name_bytes.decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
            if raw and len(raw) >= 2 and raw not in packages:
                packages.append(raw)
        pos += chunk_size

    return packages
