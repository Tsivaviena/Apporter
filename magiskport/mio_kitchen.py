from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import FileContextRule, FsConfigEntry, RomProject

KNOWN_PARTITIONS = ("system", "vendor", "product", "system_ext", "odm", "mi_ext")

_CAMERA_APK_PATTERNS = (
    "miuicam",
    "miuicamera",
    "hyperoscamera",
    "camera.apk",
)


def _normalize_fs_path(raw: str) -> str:
    p = raw.strip().replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    return p.strip("/")


def _parse_fs_config_file(path: Path, partition_hint: str = "") -> Dict[str, FsConfigEntry]:
    entries: Dict[str, FsConfigEntry] = {}
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return entries

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 4:
            continue
        rel = _normalize_fs_path(parts[0])
        if partition_hint and not rel.startswith(partition_hint + "/") and rel != partition_hint:
            rel = f"{partition_hint}/{rel}" if rel else partition_hint
        uid, gid, mode = parts[1], parts[2], parts[3]
        caps = " ".join(parts[4:]) if len(parts) > 4 else ""
        # Normalize mode to 4 digits octal if numeric
        if mode.isdigit() and len(mode) == 3:
            mode = "0" + mode
        entries[rel] = FsConfigEntry(path=rel, uid=uid, gid=gid, mode=mode, capabilities=caps, raw_line=s)
    return entries


def _parse_file_contexts_file(path: Path) -> List[FileContextRule]:
    rules: List[FileContextRule] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return rules

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        pattern = parts[0]
        context = parts[-1]
        if ":object_r:" not in context and ":" not in context:
            continue
        is_regex = any(ch in pattern for ch in "()?*+[]\\^$")
        rules.append(FileContextRule(pattern=pattern, context=context, raw_line=s, is_regex=is_regex))
    return rules


def _parse_build_props(partitions: Dict[str, str]) -> Dict[str, str]:
    props: Dict[str, str] = {}
    candidate_files: List[Path] = []
    for part in ("system", "system_ext", "product", "odm", "vendor", "mi_ext"):
        p_dir = partitions.get(part)
        if not p_dir:
            continue
        base = Path(p_dir)
        candidate_files.extend([
            base / "build.prop",
            base / "etc" / "build.prop",
        ])

    for f in candidate_files:
        if not f.is_file():
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            k = k.strip()
            v = v.strip()
            if k and k not in props:
                props[k] = v
    return props


def _resolve_partition_dir(root: Path, part: str) -> Tuple[Optional[Path], bool]:
    """Detect MIO Kitchen partition roots (handles SAR system/system, working/, project/, etc.)."""
    candidates = [root]
    for sub in ("working", "project", "erofs", "rom", "extracted"):
        c = root / sub
        if c.is_dir():
            candidates.append(c)

    for base in candidates:
        direct = base / part
        if part == "system":
            nested = direct / "system"
            if nested.is_dir() and ((nested / "priv-app").is_dir() or (nested / "framework").is_dir() or (nested / "build.prop").is_file()):
                return nested, True
            if direct.is_dir() and ((direct / "priv-app").is_dir() or (direct / "framework").is_dir() or (direct / "build.prop").is_file()):
                return direct, False
        else:
            if direct.is_dir():
                return direct, False
    return None, False


def _find_config_dir(root: Path) -> Optional[Path]:
    for c in (root / "config", root / "working" / "config", root / "project" / "config"):
        if c.is_dir():
            return c
    return None


def _discover_camera_apks(partitions: Dict[str, str]) -> List[str]:
    found: List[str] = []
    search_subdirs = ("priv-app", "app")
    for part in ("system", "product", "system_ext", "odm", "vendor", "mi_ext"):
        p_dir = partitions.get(part)
        if not p_dir:
            continue
        for sub in search_subdirs:
            s_dir = Path(p_dir) / sub
            if not s_dir.is_dir():
                continue
            for dirpath, _, filenames in os.walk(s_dir):
                for fname in filenames:
                    if not fname.lower().endswith(".apk"):
                        continue
                    low = fname.lower()
                    parent_low = os.path.basename(dirpath).lower()
                    if any(pat in low or pat in parent_low for pat in _CAMERA_APK_PATTERNS):
                        found.append(os.path.join(dirpath, fname))
    return sorted(set(found))


def probe_mio_kitchen_project(root_path: str) -> RomProject:
    """Inspect a MIO Kitchen unpacked ROM directory without modifying anything."""
    raw = root_path.strip()
    if not raw:
        return RomProject(root_path="", is_valid=False, warnings=["Aucun dossier sélectionné."])

    root = Path(raw).expanduser()
    if not root.is_dir():
        return RomProject(root_path=raw, is_valid=False, warnings=[f"Dossier introuvable : {raw}"])

    partitions: Dict[str, str] = {}
    is_sar = False
    for part in KNOWN_PARTITIONS:
        p_dir, part_sar = _resolve_partition_dir(root, part)
        if p_dir is not None:
            partitions[part] = str(p_dir)
            if part == "system" and part_sar:
                is_sar = True

    warnings: List[str] = []
    if not partitions:
        warnings.append("Aucune partition Android reconnue (system, vendor, product, system_ext, odm, mi_ext) dans ce dossier.")

    config_dir = _find_config_dir(root)
    fs_configs: Dict[str, FsConfigEntry] = {}
    file_contexts: List[FileContextRule] = []
    has_fs = False
    has_fc = False

    if config_dir is not None:
        for cfg_file in sorted(config_dir.iterdir()):
            if not cfg_file.is_file():
                continue
            low = cfg_file.name.lower()
            if "fs_config" in low:
                part_hint = ""
                for p in KNOWN_PARTITIONS:
                    if low.startswith(p + "_"):
                        part_hint = p
                        break
                parsed = _parse_fs_config_file(cfg_file, partition_hint=part_hint)
                if parsed:
                    fs_configs.update(parsed)
                    has_fs = True
            elif "file_contexts" in low:
                parsed_fc = _parse_file_contexts_file(cfg_file)
                if parsed_fc:
                    file_contexts.extend(parsed_fc)
                    has_fc = True

    # Fallback: read vendor_file_contexts inside vendor/etc/selinux if config/ missing
    if not has_fc and "vendor" in partitions:
        vfc = Path(partitions["vendor"]) / "etc" / "selinux" / "vendor_file_contexts"
        if vfc.is_file():
            file_contexts.extend(_parse_file_contexts_file(vfc))
            has_fc = bool(file_contexts)

    if config_dir is None:
        warnings.append("Dossier MIO Kitchen 'config/' absent : utilisation des contextes SELinux Android canoniques en repli.")

    props = _parse_build_props(partitions)
    device = (
        props.get("ro.product.vendor.device")
        or props.get("ro.product.system.device")
        or props.get("ro.product.device")
        or ""
    )
    platform = props.get("ro.board.platform") or props.get("ro.hardware.chipname") or props.get("ro.hardware") or ""
    model = props.get("ro.product.vendor.model") or props.get("ro.product.model") or ""
    brand = props.get("ro.product.vendor.brand") or props.get("ro.product.brand") or ""
    android_ver = props.get("ro.vendor.build.version.release") or props.get("ro.build.version.release") or ""
    sdk_raw = props.get("ro.vendor.build.version.sdk") or props.get("ro.build.version.sdk") or "0"
    sdk_int = int(sdk_raw) if sdk_raw.isdigit() else 0
    abi = props.get("ro.product.cpu.abi") or props.get("ro.vendor.product.cpu.abilist", "").split(",")[0] or "arm64-v8a"

    cam_apks = _discover_camera_apks(partitions)

    return RomProject(
        root_path=str(root),
        is_valid=bool(partitions),
        is_sar=is_sar,
        partitions=partitions,
        config_dir=str(config_dir) if config_dir else "",
        fs_configs=fs_configs,
        file_contexts=file_contexts,
        has_fs_config=has_fs,
        has_file_contexts=has_fc,
        device=device,
        platform=platform,
        model=model,
        brand=brand,
        android_version=android_ver,
        sdk_int=sdk_int,
        abi=abi,
        build_props=props,
        detected_camera_apks=cam_apks,
        warnings=warnings,
    )


def lookup_fs_config(project: RomProject, rom_rel_path: str) -> Optional[FsConfigEntry]:
    """Find the most accurate fs_config entry from MIO Kitchen metadata."""
    key = _normalize_fs_path(rom_rel_path)
    if key in project.fs_configs:
        return project.fs_configs[key]
    if key.startswith("system/system/"):
        alt = key[len("system/"):]
        if alt in project.fs_configs:
            return project.fs_configs[alt]
    return None


def lookup_file_context(project: RomProject, rom_rel_path: str) -> str:
    """Resolve an exact SELinux context from MIO Kitchen file_contexts (longest match wins)."""
    android_path = "/" + _normalize_fs_path(rom_rel_path)
    # Try normalized variants for SAR
    candidates = [android_path]
    if android_path.startswith("/system/system/"):
        candidates.append(android_path.replace("/system/system/", "/system/", 1))
    if android_path.startswith("/system/vendor/"):
        candidates.append(android_path.replace("/system/vendor/", "/vendor/", 1))

    best_len = -1
    best_ctx = ""
    for rule in project.file_contexts:
        pat = rule.pattern
        # Unescape regex-escaped slashes
        if not rule.is_regex:
            for c in candidates:
                if c == pat and len(pat) > best_len:
                    best_len = len(pat)
                    best_ctx = rule.context
        else:
            # Fast prefix skip
            raw_prefix = re.split(r"[(\[\\?*+]", pat, maxsplit=1)[0]
            if raw_prefix and not any(c.startswith(raw_prefix) for c in candidates):
                continue
            try:
                rx = re.compile(f"^(?:{pat})$")
            except re.error:
                continue
            for c in candidates:
                if rx.match(c) and len(pat) > best_len:
                    best_len = len(pat)
                    best_ctx = rule.context
    return best_ctx
