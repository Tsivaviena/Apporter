from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import List

_CAMERA_HAL_TOKENS = (
    "camera",
    "mialgo",
    "campostproc",
    "bgservice",
    "quickcamera",
    "miuicamera",
    "isp",
    "lens",
    "ois",
    "sensor",
    "camx",
    "chi",
    "media.c2",
    "media.omx",
    "display.feature",
    "vendor.xiaomi.hardware",
    "vendor.qti.hardware.camera",
    "vendor.mediatek.hardware.camera",
)


@dataclass
class VintfHalEntry:
    name: str
    hal_format: str = "hidl"
    version: str = ""
    transport: str = ""
    fqname: str = ""


def is_camera_related_hal(name: str) -> bool:
    low = name.lower()
    if any(tok in low for tok in ("camera", "campostproc", "bgservice", "mialgo", "quickcamera", "camx", "lens", "isp", "miuicamera")):
        return True
    if any(tok in low for tok in ("media.c2", "media.omx", "display.feature")):
        return True
    if "vendor.xiaomi.hardware." in low and any(sub in low for sub in ("cam", "photo", "mialgo", "fx", "display", "ml", "ai")):
        return True
    return False


def parse_manifest_xml(text: str) -> List[VintfHalEntry]:
    entries: List[VintfHalEntry] = []
    if not text or "<hal" not in text:
        return entries

    root = None
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        try:
            from lxml import etree  # type: ignore

            parser = etree.XMLParser(recover=True)
            lxml_root = etree.fromstring(text.encode("utf-8", errors="ignore"), parser=parser)
            if lxml_root is not None:
                root = ET.fromstring(etree.tostring(lxml_root))
        except Exception:
            return entries

    if root is None:
        return entries

    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        if tag != "hal":
            continue
        hal_format = elem.attrib.get("format", "hidl")
        name = ""
        version = ""
        transport = ""
        fqname = ""
        for child in elem:
            ctag = child.tag.split("}")[-1].lower()
            val = (child.text or "").strip()
            if ctag == "name":
                name = val
            elif ctag == "version" and not version:
                version = val
            elif ctag == "transport" and not transport:
                transport = val
            elif ctag == "fqname" and not fqname:
                fqname = val
        if name:
            entries.append(
                VintfHalEntry(
                    name=name,
                    hal_format=hal_format,
                    version=version,
                    transport=transport,
                    fqname=fqname,
                )
            )
    return entries
