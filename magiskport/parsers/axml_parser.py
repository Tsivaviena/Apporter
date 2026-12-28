from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional

RES_NULL_TYPE = 0x0000
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_RESOURCE_MAP_TYPE = 0x0180

TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

UTF8_FLAG = 1 << 8


@dataclass
class ParsedManifest:
    package_name: str = ""
    version_name: str = ""
    version_code: int = 0
    shared_user_id: str = ""
    uses_libraries: List[str] = field(default_factory=list)
    uses_native_libraries: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    defined_permissions: List[str] = field(default_factory=list)
    provider_authorities: List[str] = field(default_factory=list)
    intent_actions: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    receivers: List[str] = field(default_factory=list)
    raw_errors: List[str] = field(default_factory=list)


def _decode_utf8_len(data: bytes, pos: int) -> tuple[int, int]:
    first = data[pos]
    pos += 1
    if first & 0x80:
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _decode_utf16_len(data: bytes, pos: int) -> tuple[int, int]:
    first = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    if first & 0x8000:
        second = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> List[str]:
    if chunk_start + 28 > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8
    )
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_base = chunk_start + 28
    pool_base = chunk_start + strings_start
    chunk_end = min(len(data), chunk_start + chunk_size)
    strings: List[str] = []

    for i in range(string_count):
        off_pos = offsets_base + i * 4
        if off_pos + 4 > chunk_end:
            strings.append("")
            continue
        str_off = struct.unpack_from("<I", data, off_pos)[0]
        pos = pool_base + str_off
        if pos >= chunk_end:
            strings.append("")
            continue
        try:
            if is_utf8:
                _u16_len, pos = _decode_utf8_len(data, pos)
                byte_len, pos = _decode_utf8_len(data, pos)
                raw = data[pos : min(chunk_end, pos + byte_len)]
                strings.append(raw.decode("utf-8", errors="ignore"))
            else:
                char_len, pos = _decode_utf16_len(data, pos)
                raw = data[pos : min(chunk_end, pos + char_len * 2)]
                strings.append(raw.decode("utf-16le", errors="ignore"))
        except (IndexError, struct.error):
            strings.append("")
    return strings


def _append_unique(target: List[str], value: str) -> None:
    val = value.strip()
    if val and val not in target:
        target.append(val)


def _record_element(manifest: ParsedManifest, tag: str, attrs: dict[str, str]) -> None:
    tag_low = tag.split("}")[-1].lower()

    def get_attr(*names: str) -> str:
        for n in names:
            if n in attrs and attrs[n]:
                return attrs[n]
            for k, v in attrs.items():
                if k.split("}")[-1] == n and v:
                    return v
        return ""

    if tag_low == "manifest":
        pkg = get_attr("package")
        if pkg:
            manifest.package_name = pkg
        vn = get_attr("versionName")
        if vn:
            manifest.version_name = vn
        vc = get_attr("versionCode")
        if vc:
            try:
                manifest.version_code = int(vc, 0)
            except ValueError:
                pass
        suid = get_attr("sharedUserId")
        if suid:
            manifest.shared_user_id = suid
    elif tag_low == "uses-library":
        _append_unique(manifest.uses_libraries, get_attr("name"))
    elif tag_low == "uses-native-library":
        _append_unique(manifest.uses_native_libraries, get_attr("name"))
    elif tag_low == "uses-permission":
        _append_unique(manifest.permissions, get_attr("name"))
    elif tag_low == "uses-permission-sdk-23":
        _append_unique(manifest.permissions, get_attr("name"))
    elif tag_low == "permission":
        _append_unique(manifest.defined_permissions, get_attr("name"))
    elif tag_low == "provider":
        auths = get_attr("authorities")
        for part in auths.split(";"):
            _append_unique(manifest.provider_authorities, part)
    elif tag_low == "action":
        _append_unique(manifest.intent_actions, get_attr("name"))
    elif tag_low == "service":
        _append_unique(manifest.services, get_attr("name"))
    elif tag_low == "receiver":
        _append_unique(manifest.receivers, get_attr("name"))


def _parse_text_xml(data: bytes) -> ParsedManifest:
    manifest = ParsedManifest()
    try:
        root = ET.fromstring(data.decode("utf-8", errors="ignore"))
    except ET.ParseError as exc:
        manifest.raw_errors.append(f"XML texte invalide: {exc}")
        return manifest

    for elem in root.iter():
        _record_element(manifest, elem.tag, dict(elem.attrib))
    return manifest


def _parse_axml(data: bytes) -> ParsedManifest:
    manifest = ParsedManifest()
    if len(data) < 8:
        manifest.raw_errors.append("AXML trop court")
        return manifest

    file_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        return _parse_text_xml(data)

    pos = header_size
    limit = min(len(data), total_size if total_size >= header_size else len(data))
    strings: List[str] = []

    def get_str(idx: int) -> str:
        if 0 <= idx < len(strings):
            return strings[idx]
        return ""

    while pos + 8 <= limit:
        chunk_type, chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos, chunk_size)
        elif chunk_type == RES_XML_START_ELEMENT_TYPE and pos + 36 <= len(data):
            elem_base = pos + 16
            if elem_base + 20 <= pos + chunk_size:
                _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                    "<IIHHH", data, elem_base
                )
                tag_name = get_str(name_idx)
                attrs: dict[str, str] = {}
                actual_attr_size = max(20, attr_size)
                attrs_base = elem_base + attr_start
                for i in range(attr_count):
                    a_pos = attrs_base + i * actual_attr_size
                    if a_pos + 20 > pos + chunk_size:
                        break
                    _a_ns, a_name, a_raw_val, _val_size, _val_res0, val_type, val_data = struct.unpack_from(
                        "<IIIHBBI", data, a_pos
                    )
                    attr_name = get_str(a_name)
                    if not attr_name:
                        continue
                    attr_val = ""
                    if a_raw_val != 0xFFFFFFFF:
                        attr_val = get_str(a_raw_val)
                    elif val_type == TYPE_STRING:
                        attr_val = get_str(val_data)
                    elif val_type == TYPE_INT_DEC:
                        attr_val = str(struct.unpack("<i", struct.pack("<I", val_data))[0])
                    elif val_type == TYPE_INT_HEX:
                        attr_val = hex(val_data)
                    elif val_type == TYPE_INT_BOOLEAN:
                        attr_val = "true" if val_data != 0 else "false"
                    if attr_val:
                        attrs[attr_name] = attr_val
                if tag_name:
                    _record_element(manifest, tag_name, attrs)

        pos += chunk_size

    return manifest


def parse_manifest_bytes(data: bytes) -> ParsedManifest:
    if not data:
        return ParsedManifest(raw_errors=["Manifest vide"])
    stripped = data.lstrip()
    if stripped.startswith(b"<"):
        return _parse_text_xml(data)
    return _parse_axml(data)
