from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Set

from .arsc_parser import parse_arsc_packages
from .axml_parser import ParsedManifest, parse_manifest_bytes

_SO_REGEX = re.compile(rb"lib[A-Za-z0-9_.\-+]{2,80}\.so\b")
_HAL_REGEX = re.compile(rb"(?:vendor\.[a-z0-9_]+|android\.hardware)\.[a-z0-9_.]*?(?:camera|cam|mi|algo|postproc|mialgo|display|media|biometrics|isp|sensor)[a-z0-9_.]*", re.IGNORECASE)
_PROP_REGEX = re.compile(rb"(?:ro|persist|vendor|camera|debug)\.(?:vendor\.|product\.|system\.)?(?:camera|cam|miui|aux|mialgo|eis|ois|hdr|sat|bokeh|raw|heif)[a-zA-Z0-9_.\-]{1,64}")
_CONFIG_PATH_REGEX = re.compile(rb"/(?:vendor|system|product|system_ext|odm)/(?:etc|lib64|lib|bin)/[a-zA-Z0-9_.\-/]{3,90}")
_PKG_HINT_REGEX = re.compile(rb"\b(?:com\.miui\.[a-z0-9_]{2,40}|com\.xiaomi\.[a-z0-9_]{2,40}|com\.android\.camera[a-z0-9_.]*|miui\.[a-z0-9_]{2,30})\b")
_FEATURE_HINT_REGEX = re.compile(rb"(?:support_|is_camera_|camera_)[a-z0-9_]{3,50}")

_BOGUS_SO_SUBSTRINGS = (
    ".png.",
    ".jpg.",
    ".webp.",
    ".xml.",
    ".mode.",
    ".enabled.",
    ".disabled.",
    ".checker.",
    ".info.",
    ".config.",
    "_ratio.so",
    "availablelimit",
    "streamconfig",
    "lib.so",
    "libc.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
)

_MAX_DEX_SCAN_BYTES = 16 * 1024 * 1024  # per dex entry safety cap
_MAX_TOTAL_DEX_ENTRIES = 12


@dataclass
class ApkInspection:
    path: str
    is_valid: bool = False
    size_bytes: int = 0
    manifest: ParsedManifest = field(default_factory=ParsedManifest)
    embedded_libs: List[str] = field(default_factory=list)
    arsc_packages: List[str] = field(default_factory=list)
    dex_lib_hints: List[str] = field(default_factory=list)
    dex_pkg_hints: List[str] = field(default_factory=list)
    hal_hints: List[str] = field(default_factory=list)
    prop_hints: List[str] = field(default_factory=list)
    config_path_hints: List[str] = field(default_factory=list)
    feature_hints: List[str] = field(default_factory=list)
    device_feature_entries: List[str] = field(default_factory=list)
    error: str = ""


def is_plausible_native_lib_name(name: str) -> bool:
    """Filter bogus regex matches pulled from DEX string tables (e.g. .png.so, .mode.so)."""
    n = name.strip()
    if not n.startswith("lib") or not n.endswith(".so"):
        return False
    if len(n) < 7 or len(n) > 84:
        return False
    low = n.lower()
    if any(bad in low for bad in _BOGUS_SO_SUBSTRINGS):
        return False
    stem = low[3:-3]
    if not stem or stem.startswith(".") or stem.endswith(".") or ".." in stem:
        return False
    # Bogus dotted property/key names rarely happen in real Android .so files
    if stem.count(".") >= 2 and not re.search(r"\.\d", stem):
        return False
    if any(tok in stem for tok in ("enabled", "checker", "descriptor", "available", "callback")):
        return False
    return bool(re.match(r"^[a-z0-9][a-z0-9_.\-+]*$", stem))


def _scan_text_bytes(
    blob: bytes,
    lib_hints: Set[str],
    pkg_hints: Set[str],
    hal_hints: Set[str],
    prop_hints: Set[str],
    config_hints: Set[str],
    feature_hints: Set[str],
) -> None:
    for m in _SO_REGEX.findall(blob):
        s = m.decode("ascii", errors="ignore")
        if is_plausible_native_lib_name(s):
            lib_hints.add(s)

    for m in _HAL_REGEX.findall(blob):
        s = m.decode("ascii", errors="ignore").rstrip(".")
        if 10 <= len(s) <= 80 and "." in s:
            hal_hints.add(s)

    for m in _PROP_REGEX.findall(blob):
        s = m.decode("ascii", errors="ignore").rstrip(".")
        if 8 <= len(s) <= 72:
            prop_hints.add(s)

    for m in _CONFIG_PATH_REGEX.findall(blob):
        s = m.decode("ascii", errors="ignore")
        if not s.endswith("/") and len(s) >= 12:
            config_hints.add(s)

    for m in _PKG_HINT_REGEX.findall(blob):
        s = m.decode("ascii", errors="ignore").rstrip(".")
        if len(s) >= 8:
            pkg_hints.add(s)

    for m in _FEATURE_HINT_REGEX.findall(blob):
        s = m.decode("ascii", errors="ignore").lower()
        if len(s) >= 8:
            feature_hints.add(s)


def inspect_apk(path: str | Path, scan_dex: bool = True) -> ApkInspection:
    p = Path(path)
    if not p.is_file():
        return ApkInspection(path=str(p), is_valid=False, error="Fichier introuvable")

    try:
        size = p.stat().st_size
    except OSError as exc:
        return ApkInspection(path=str(p), is_valid=False, error=str(exc))

    res = ApkInspection(path=str(p), size_bytes=size)
    lib_hints: Set[str] = set()
    pkg_hints: Set[str] = set()
    hal_hints: Set[str] = set()
    prop_hints: Set[str] = set()
    config_hints: Set[str] = set()
    feature_hints: Set[str] = set()

    try:
        with zipfile.ZipFile(p, "r") as zf:
            names = zf.namelist()
            res.is_valid = True

            if "AndroidManifest.xml" in names:
                res.manifest = parse_manifest_bytes(zf.read("AndroidManifest.xml"))

            if "resources.arsc" in names:
                info = zf.getinfo("resources.arsc")
                if info.file_size <= 64 * 1024 * 1024:
                    res.arsc_packages = parse_arsc_packages(zf.read("resources.arsc"))

            dex_entries = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
            for n in names:
                low = n.lower()
                if low.startswith("lib/") and low.endswith(".so"):
                    res.embedded_libs.append(n)
                elif low.startswith("assets/device_features/") and low.endswith(".xml"):
                    res.device_feature_entries.append(n)
                    try:
                        blob = zf.read(n)
                        _scan_text_bytes(blob, lib_hints, pkg_hints, hal_hints, prop_hints, config_hints, feature_hints)
                    except (OSError, zipfile.BadZipFile, RuntimeError):
                        pass
                elif scan_dex and (low.startswith("assets/") or low.startswith("res/raw/")) and low.endswith((".xml", ".json", ".txt", ".conf", ".cfg")):
                    info = zf.getinfo(n)
                    if info.file_size <= 2 * 1024 * 1024:
                        try:
                            blob = zf.read(n)
                            _scan_text_bytes(blob, lib_hints, pkg_hints, hal_hints, prop_hints, config_hints, feature_hints)
                        except (OSError, zipfile.BadZipFile, RuntimeError):
                            pass

            if scan_dex:
                for dex_name in sorted(dex_entries)[:_MAX_TOTAL_DEX_ENTRIES]:
                    info = zf.getinfo(dex_name)
                    if info.file_size > _MAX_DEX_SCAN_BYTES:
                        continue
                    try:
                        blob = zf.read(dex_name)
                        _scan_text_bytes(blob, lib_hints, pkg_hints, hal_hints, prop_hints, config_hints, feature_hints)
                    except (OSError, zipfile.BadZipFile, RuntimeError):
                        continue
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        res.is_valid = False
        res.error = str(exc)

    res.embedded_libs = sorted(set(res.embedded_libs))
    res.dex_lib_hints = sorted(lib_hints)
    res.dex_pkg_hints = sorted(pkg_hints)
    res.hal_hints = sorted(hal_hints)
    res.prop_hints = sorted(prop_hints)
    res.config_path_hints = sorted(config_hints)
    res.feature_hints = sorted(feature_hints)
    res.device_feature_entries = sorted(set(res.device_feature_entries))
    return res
