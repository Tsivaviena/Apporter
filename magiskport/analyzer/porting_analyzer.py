from __future__ import annotations

import hashlib
import os
import re
import threading
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

from ..mio_kitchen import lookup_fs_config
from ..models import (
    AnalysisLayer,
    ApkPackageProfile,
    DependencyKind,
    DependencyRecord,
    ExtractionMode,
    MatchStatus,
    ModuleConfig,
    PortingReport,
    RiskLevel,
    RomProject,
)
from ..parsers.apk_inspector import inspect_apk, is_plausible_native_lib_name
from ..parsers.device_features import build_feature_diagnostics, parse_camera_flags
from ..parsers.elf_parser import parse_elf_file
from ..parsers.vintf_parser import is_camera_related_hal as vintf_is_cam_hal
from ..parsers.vintf_parser import parse_manifest_xml
from .decision_engine import (
    classify_apk_role,
    detect_soc_family,
    detect_target_oem,
    evaluate_porting,
    is_camera_relevant_hal,
    is_opposite_soc,
    is_unrelated_oem_config,
    resolve_se_context,
)

ProgressCb = Optional[Callable[[int, str], None]]
LogCb = Optional[Callable[[str], None]]

_SEED_APK_PATTERNS = (
    "miui.apk",
    "miuicamera-res",
    "miui-framework-res",
    "framework-miui-res",
    "framework-ext-res",
    "miuisystem",
    "parallelservice",
    "campostproc",
    "mialgo",
    "mimoji",
    "scanner",
)

_SEED_FRAMEWORK_JARS = (
    "zxing.jar",
    "cloud-common.jar",
    "miui-framework.jar",
    "miuisystem.jar",
    "miui.jar",
    "xiaomi-framework.jar",
)

_CAMERA_CONFIG_KEYWORDS = (
    "camera",
    "camx",
    "chi",
    "sensor",
    "chromatix",
    "tuning",
    "mialgo",
    "bokeh",
    "night",
    "portrait",
    "hdr",
    "eis",
    "ois",
    "lens",
    "macro",
    "tele",
    "aux",
    "dualcam",
    "arcsoft",
    "vidhance",
)

_AUX_PROPS = (
    "vendor.camera.aux.packagelist",
    "persist.vendor.camera.privapp.list",
    "vendor.camera.aux.packageblacklist",
    "persist.camera.privapp.list",
    "persist.vendor.camera.enable_sat",
    "persist.vendor.camera.mialgo",
    "persist.vendor.camera.eis.enable",
    "persist.vendor.camera.ois.enable",
    "ro.product.camera.brand",
    "ro.camera.sound.forced",
    "ro.vendor.camera.aux.packagelist",
)

_EXTERNAL_SYSTEM_LIBS = {
    "libc.so",
    "libc++.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libz.so",
    "libandroid.so",
    "libEGL.so",
    "libGLESv1_CM.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libvulkan.so",
    "libjnigraphics.so",
    "libOpenSLES.so",
    "libOpenMAXAL.so",
    "libaaudio.so",
    "libamidi.so",
    "libcamera2ndk.so",
    "libmediandk.so",
    "libnativewindow.so",
    "libsync.so",
    "libneuralnetworks.so",
    "libbinder_ndk.so",
    "ld-android.so",
}

_SHA_CACHE: Dict[Tuple[str, int, int], str] = {}


def _sha256_file(path: str) -> str:
    try:
        st = os.stat(path)
        key = (path, st.st_size, st.st_mtime_ns)
        if key in _SHA_CACHE:
            return _SHA_CACHE[key]
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        digest = h.hexdigest()
        _SHA_CACHE[key] = digest
        return digest
    except OSError:
        return ""


def _rom_rel_path(partition: str, part_root: str, full_path: str) -> str:
    rel = os.path.relpath(full_path, part_root).replace("\\", "/")
    return f"{partition}/{rel}".strip("/")


def _magisk_rel_path(partition: str, part_root: str, full_path: str) -> str:
    rel = os.path.relpath(full_path, part_root).replace("\\", "/")
    if partition == "system":
        return f"system/{rel}".strip("/")
    return f"system/{partition}/{rel}".strip("/")


def _resolve_target_file(target: RomProject, rom_rel: str) -> str:
    parts = rom_rel.split("/", 1)
    if len(parts) != 2:
        return ""
    part, sub = parts
    t_root = target.partitions.get(part)
    if not t_root:
        return ""
    cand = os.path.join(t_root, sub)
    if os.path.isfile(cand) or os.path.islink(cand):
        return cand
    return ""


def _resolve_symlink_in_project(project: RomProject, link_path: str) -> str:
    """Resolve an absolute/relative Android symlink strictly inside the unpacked ROM tree."""
    try:
        raw_target = os.readlink(link_path)
    except OSError:
        return ""

    if raw_target.startswith("/"):
        norm = raw_target.lstrip("/")
        if norm.startswith("system/system/"):
            norm = norm[len("system/"):]
        for p_name, p_root in project.partitions.items():
            if norm.startswith(p_name + "/"):
                sub = norm[len(p_name) + 1 :]
                cand = os.path.join(p_root, sub)
                if os.path.isfile(cand):
                    return cand
        # Some vendor symlinks point to /system/vendor/...
        if norm.startswith("system/vendor/") and "vendor" in project.partitions:
            sub = norm[len("system/vendor/"):]
            cand = os.path.join(project.partitions["vendor"], sub)
            if os.path.isfile(cand):
                return cand
        return ""

    cand = os.path.normpath(os.path.join(os.path.dirname(link_path), raw_target))
    # Prevent escaping outside project root
    proj_real = os.path.realpath(project.root_path)
    cand_real = os.path.realpath(cand)
    if cand_real.startswith(proj_real) and os.path.isfile(cand_real):
        return cand_real
    return ""


def _file_perm_for_path(rom_rel: str, is_dir: bool = False) -> str:
    if is_dir:
        return "0755"
    low = rom_rel.lower()
    if "/bin/" in low:
        return "0755"
    return "0644"


def _is_dedicated_app_folder(apk_path: str) -> bool:
    """Ensure we NEVER treat /system/framework/ or /system/app/ itself as an app subfolder."""
    parent = os.path.basename(os.path.dirname(apk_path)).lower()
    grandparent = os.path.basename(os.path.dirname(os.path.dirname(apk_path))).lower()
    if parent in ("framework", "app", "priv-app", "overlay", "system", "product", "system_ext", "vendor", "odm"):
        return False
    return grandparent in ("app", "priv-app", "overlay")


def _extract_pkg_from_xml_text(text: str) -> List[str]:
    return re.findall(r'package\s*=\s*"([^"]+)"', text)


class _SourceIndex:
    def __init__(self, project: RomProject):
        self.project = project
        # APK/JAR indexes: filename_lower -> list[(partition, part_root, full_path)]
        self.apks_by_name: Dict[str, List[Tuple[str, str, str]]] = {}
        self.jars_by_name: Dict[str, List[Tuple[str, str, str]]] = {}
        self.all_apks: List[Tuple[str, str, str]] = []
        self.all_jars: List[Tuple[str, str, str]] = []
        # Lib indexes: libname -> list[(abi_bucket, partition, part_root, full_path, is_symlink, real_source)]
        self.libs_by_name: Dict[str, List[Tuple[str, str, str, str, bool, str]]] = {}
        self.overlay_apks: List[Tuple[str, str, str]] = []
        self._build()

    def _build(self) -> None:
        for part in ("system", "system_ext", "product", "odm", "vendor", "mi_ext"):
            p_root = self.project.partitions.get(part)
            if not p_root:
                continue

            for sub in ("priv-app", "app", "overlay", "framework"):
                base = os.path.join(p_root, sub)
                if not os.path.isdir(base):
                    continue
                for dirpath, _, filenames in os.walk(base):
                    for fn in filenames:
                        low = fn.lower()
                        full = os.path.join(dirpath, fn)
                        if low.endswith(".apk"):
                            entry = (part, p_root, full)
                            if sub == "overlay":
                                self.overlay_apks.append(entry)
                            self.all_apks.append(entry)
                            self.apks_by_name.setdefault(low, []).append(entry)
                        elif low.endswith(".jar") and sub == "framework":
                            entry = (part, p_root, full)
                            self.all_jars.append(entry)
                            self.jars_by_name.setdefault(low, []).append(entry)

            for lib_sub in (
                "lib64",
                "lib",
                "lib64/camera",
                "lib/camera",
                "lib64/hw",
                "lib/hw",
                "lib64/rfsa/adsp",
                "lib/rfsa/adsp",
            ):
                base = os.path.join(p_root, lib_sub)
                if not os.path.isdir(base):
                    continue
                abi = "arm64-v8a" if "lib64" in lib_sub else "armeabi-v7a"
                try:
                    entries = list(os.scandir(base))
                except OSError:
                    continue
                for de in entries:
                    if not de.name.endswith(".so"):
                        continue
                    is_sym = de.is_symlink()
                    resolved = _resolve_symlink_in_project(self.project, de.path) if is_sym else de.path
                    self.libs_by_name.setdefault(de.name, []).append(
                        (abi, part, p_root, de.path, is_sym, resolved)
                    )


class PortingAnalyzer:
    """Exhaustive multi-pass transitive MIUI camera dependency extractor (100% offline)."""

    def analyze(
        self,
        source: RomProject,
        target: RomProject,
        config: ModuleConfig,
        selected_camera_apks: Optional[List[str]] = None,
        progress_cb: ProgressCb = None,
        log_cb: LogCb = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> PortingReport:
        def report_progress(pct: int, msg: str) -> None:
            if progress_cb:
                progress_cb(pct, msg)
            if log_cb:
                log_cb(msg)

        def check_cancel() -> None:
            if cancel_event and cancel_event.is_set():
                raise RuntimeError("Analyse annulée par l'utilisateur.")

        target_soc = detect_soc_family(target)
        source_oem = detect_target_oem(source)
        noise_count = 0
        warnings: List[str] = list(source.warnings) + list(target.warnings)

        report_progress(5, "Indexation complète des partitions source et cible…")
        src_idx = _SourceIndex(source)
        tgt_idx = _SourceIndex(target)
        check_cancel()

        # Helper to deduplicate DependencyRecords by normalized rom_rel_path
        records_by_rel: Dict[str, DependencyRecord] = {}
        bundled_lib_names: Set[str] = set()
        seen_apk_paths: Set[str] = set()
        apk_profiles: List[ApkPackageProfile] = []
        profiles_by_path: Dict[str, ApkPackageProfile] = {}

        def add_record(
            name: str,
            layer: AnalysisLayer,
            kind: DependencyKind,
            partition: str,
            part_root: str,
            src_path: str,
            required_by: str,
            discovery_reason: str,
            risk: RiskLevel = RiskLevel.MEDIUM,
            note: str = "",
            is_symlink: bool = False,
            symlink_target: str = "",
            abi: str = "",
            virtual_content: Optional[str] = None,
            custom_rom_rel: str = "",
        ) -> Optional[DependencyRecord]:
            rom_rel = custom_rom_rel or _rom_rel_path(partition, part_root, src_path)
            mag_rel = (
                (f"system/{custom_rom_rel}" if not custom_rom_rel.startswith("system/") else custom_rom_rel)
                if custom_rom_rel
                else _magisk_rel_path(partition, part_root, src_path)
            )
            key = rom_rel.lower()
            if key in records_by_rel:
                existing = records_by_rel[key]
                if required_by and required_by not in existing.required_by:
                    existing.required_by.append(required_by)
                return existing

            tgt_path = _resolve_target_file(target, rom_rel)
            src_size = 0
            src_sha = ""
            tgt_size = 0
            tgt_sha = ""
            if virtual_content is not None:
                raw_bytes = virtual_content.encode("utf-8")
                src_size = len(raw_bytes)
                src_sha = hashlib.sha256(raw_bytes).hexdigest()
            elif src_path and os.path.isfile(src_path):
                try:
                    src_size = os.path.getsize(src_path)
                except OSError:
                    src_size = 0
                # Compute SHA for comparison or small/medium files (and always if target exists)
                if tgt_path or src_size <= 80 * 1024 * 1024:
                    src_sha = _sha256_file(src_path)

            if tgt_path and os.path.isfile(tgt_path):
                try:
                    tgt_size = os.path.getsize(tgt_path)
                except OSError:
                    tgt_size = 0
                if src_sha and (tgt_size == src_size or tgt_size <= 80 * 1024 * 1024):
                    tgt_sha = _sha256_file(tgt_path)

            if tgt_path and src_sha and tgt_sha and src_sha == tgt_sha:
                status = MatchStatus.MATCH
                risk_final = RiskLevel.LOW
            elif not tgt_path:
                status = MatchStatus.MISSING
                risk_final = risk
            else:
                status = MatchStatus.MISMATCH
                risk_final = risk

            fs_entry = lookup_fs_config(target, rom_rel) or lookup_fs_config(source, rom_rel)
            uid = fs_entry.uid if fs_entry else "0"
            gid = fs_entry.gid if fs_entry else "0"
            mode = fs_entry.mode if fs_entry else _file_perm_for_path(rom_rel)
            caps = fs_entry.capabilities if fs_entry else ""

            se_ctx, se_src = resolve_se_context(target, source, rom_rel, file_mode=mode)

            rec = DependencyRecord(
                id=f"{kind.value}:{rom_rel}",
                name=name,
                layer=layer,
                kind=kind,
                status=status,
                risk=risk_final,
                partition=partition,
                source_path=src_path,
                target_path=tgt_path,
                magisk_rel_path=mag_rel,
                rom_rel_path=rom_rel,
                source_size=src_size,
                target_size=tgt_size,
                source_sha256=src_sha,
                target_sha256=tgt_sha,
                abi=abi,
                uid=uid,
                gid=gid,
                file_mode=mode,
                capabilities=caps,
                se_context=se_ctx,
                se_context_source=se_src,
                is_symlink=is_symlink,
                symlink_target=symlink_target,
                required_by=[required_by] if required_by else [],
                discovery_reason=discovery_reason,
                note=note,
                virtual_content=virtual_content,
            )
            records_by_rel[key] = rec
            return rec

        # Seed queue with selected camera APKs + known MIUI core/framework APKs & JARs
        report_progress(12, "Sélection initiale des APKs caméra et noyau MIUI…")
        queue: deque[Tuple[str, str, str, str, str, str]] = deque()
        # tuple: (part, part_root, path, category, discovered_from, reason)

        initial_cams = selected_camera_apks if selected_camera_apks else list(source.detected_camera_apks)
        if not initial_cams:
            warnings.append("Aucune APK MiuiCamera détectée automatiquement dans la source.")

        for cam_path in initial_cams:
            for part, p_root, full in src_idx.all_apks:
                if os.path.abspath(full) == os.path.abspath(cam_path):
                    queue.append((part, p_root, full, "CAMERA_APK", "Sélection utilisateur", "APK caméra principale"))
                    break

        for part, p_root, full in src_idx.all_apks:
            fname_low = os.path.basename(full).lower()
            if any(pat in fname_low for pat in _SEED_APK_PATTERNS):
                cat = "FRAMEWORK_RES_APK" if ("-res" in fname_low or "framework" in fname_low) else "MIUI_COMPANION_APK"
                queue.append((part, p_root, full, cat, "Auto-découverte MIUI", "Brique MIUI/framework essentielle"))

        for part, p_root, full in src_idx.all_jars:
            fname_low = os.path.basename(full).lower()
            if fname_low in _SEED_FRAMEWORK_JARS:
                queue.append((part, p_root, full, "FRAMEWORK_JAR", "Auto-découverte MIUI", "JAR framework MIUI/caméra"))

        # Quick index of APK metadata for transitive lookup by packageName, permission, provider, action
        report_progress(18, "Pré-analyse des manifestes pour résolution transitive BFS…")
        pkg_to_apks: Dict[str, List[Tuple[str, str, str]]] = {}
        perm_def_to_apks: Dict[str, List[Tuple[str, str, str]]] = {}
        auth_to_apks: Dict[str, List[Tuple[str, str, str]]] = {}
        action_to_apks: Dict[str, List[Tuple[str, str, str]]] = {}

        # Scan candidate MIUI/framework/camera APKs fast (no DEX scan for indexing)
        def _is_candidate_for_ecosystem(path: str) -> bool:
            low = path.lower()
            return any(t in low for t in ("miui", "xiaomi", "hyperos", "cam", "gallery", "media", "scanner", "mimoji", "doc", "framework", "ext-res", "parallel"))

        for part, p_root, full in src_idx.all_apks:
            if not _is_candidate_for_ecosystem(full):
                continue
            check_cancel()
            info = inspect_apk(full, scan_dex=False)
            if not info.is_valid:
                continue
            m = info.manifest
            entry = (part, p_root, full)
            if m.package_name:
                pkg_to_apks.setdefault(m.package_name.lower(), []).append(entry)
            for p_def in m.defined_permissions:
                perm_def_to_apks.setdefault(p_def.lower(), []).append(entry)
            for auth in m.provider_authorities:
                auth_to_apks.setdefault(auth.lower(), []).append(entry)
            for act in m.intent_actions:
                if act.startswith(("miui.", "com.miui.", "com.xiaomi.")):
                    action_to_apks.setdefault(act.lower(), []).append(entry)

        # Multi-pass BFS transitive extraction (ALL APKs MIUI + framework APKs + JARs)
        transitive_passes = 0
        all_hal_hints: Set[str] = set()
        all_dex_libs: Dict[str, List[str]] = {}
        all_prop_hints: Set[str] = set()
        all_config_hints: Set[str] = set()
        all_feature_hints: Set[str] = set()
        max_passes = 6

        while queue and transitive_passes < max_passes:
            check_cancel()
            level_size = len(queue)
            transitive_passes += 1
            report_progress(
                min(52, 22 + transitive_passes * 5),
                f"Passe transitive #{transitive_passes} ({level_size} APK/JAR à analyser)…",
            )
            for _ in range(level_size):
                part, p_root, full, category, disc_from, disc_reason = queue.popleft()
                norm_full = os.path.abspath(full)
                if norm_full in seen_apk_paths:
                    prof_existing = profiles_by_path.get(norm_full)
                    if prof_existing:
                        if disc_from and disc_from not in prof_existing.discovered_from:
                            prof_existing.discovered_from.append(disc_from)
                        if disc_reason and disc_reason not in prof_existing.discovery_reasons:
                            prof_existing.discovery_reasons.append(disc_reason)
                    continue
                seen_apk_paths.add(norm_full)

                insp = inspect_apk(full, scan_dex=True)
                fname = os.path.basename(full)
                is_priv = "/priv-app/" in full.replace("\\", "/").lower()
                m = insp.manifest
                rom_rel = _rom_rel_path(part, p_root, full)

                profile = ApkPackageProfile(
                    path=full,
                    partition=part,
                    rel_path=rom_rel,
                    category=category,
                    package_name=m.package_name or os.path.splitext(fname)[0],
                    version_name=m.version_name,
                    version_code=m.version_code,
                    shared_user_id=m.shared_user_id,
                    size_bytes=insp.size_bytes,
                    is_privileged=is_priv,
                    exists=insp.is_valid,
                    error=insp.error or None,
                    discovered_from=[disc_from] if disc_from else [],
                    discovery_reasons=[disc_reason] if disc_reason else [],
                    uses_libraries=m.uses_libraries,
                    uses_native_libraries=m.uses_native_libraries,
                    permissions=m.permissions,
                    defined_permissions=m.defined_permissions,
                    provider_authorities=m.provider_authorities,
                    intent_actions=m.intent_actions,
                    embedded_libs=insp.embedded_libs,
                    arsc_packages=insp.arsc_packages,
                    dex_lib_hints=insp.dex_lib_hints,
                    dex_pkg_hints=insp.dex_pkg_hints,
                    hal_hints=insp.hal_hints,
                    prop_hints=insp.prop_hints,
                    config_path_hints=insp.config_path_hints,
                    feature_hints=insp.feature_hints,
                )
                role_label, role_desc, role_crit = classify_apk_role(profile)
                profile.role_label = role_label
                profile.role_description = role_desc
                profile.role_criticality = role_crit
                apk_profiles.append(profile)
                profiles_by_path[norm_full] = profile

                # Record bundled embedded libs (never double-count as missing!)
                for emb in insp.embedded_libs:
                    bundled_lib_names.add(os.path.basename(emb))

                # Add the APK/JAR itself
                dep_kind = {
                    "CAMERA_APK": DependencyKind.CAMERA_APK,
                    "FRAMEWORK_RES_APK": DependencyKind.FRAMEWORK_RES_APK,
                    "FRAMEWORK_JAR": DependencyKind.FRAMEWORK_JAR,
                }.get(category, DependencyKind.MIUI_COMPANION_APK)

                add_record(
                    name=fname,
                    layer=AnalysisLayer.APK_FRAMEWORK,
                    kind=dep_kind,
                    partition=part,
                    part_root=p_root,
                    src_path=full,
                    required_by=disc_from or fname,
                    discovery_reason=disc_reason or role_label,
                    risk=RiskLevel.CRITICAL if role_crit == "CRITIQUE" else RiskLevel.HIGH,
                    note=f"{role_label} ({profile.package_name})",
                )

                # Scan sibling lib/ and lib64/ ONLY inside dedicated app subfolders (handles symlinks!)
                if category != "FRAMEWORK_JAR" and _is_dedicated_app_folder(full):
                    app_dir = os.path.dirname(full)
                    for lib_root_name in ("lib", "lib64"):
                        lib_dir = os.path.join(app_dir, lib_root_name)
                        if not os.path.isdir(lib_dir):
                            continue
                        for dirpath, _, filenames in os.walk(lib_dir):
                            for lfn in filenames:
                                if not lfn.endswith(".so"):
                                    continue
                                lfull = os.path.join(dirpath, lfn)
                                is_sym = os.path.islink(lfull)
                                raw_sym = ""
                                real_src = lfull
                                if is_sym:
                                    try:
                                        raw_sym = os.readlink(lfull)
                                    except OSError:
                                        raw_sym = ""
                                    resolved = _resolve_symlink_in_project(source, lfull)
                                    if resolved:
                                        real_src = resolved
                                        profile.symlinks_resolved[lfn] = resolved
                                profile.sibling_libs.append(lfn)
                                bundled_lib_names.add(lfn)
                                abi = "arm64-v8a" if ("64" in dirpath or "arm64" in dirpath) else "armeabi-v7a"
                                add_record(
                                    name=lfn,
                                    layer=AnalysisLayer.ELF_LIB,
                                    kind=DependencyKind.SIBLING_LIB,
                                    partition=part,
                                    part_root=p_root,
                                    src_path=real_src,
                                    required_by=fname,
                                    discovery_reason=(
                                        f"Symlink résolu depuis {app_dir} -> {raw_sym}"
                                        if is_sym
                                        else f"Lib compagnon dans {os.path.relpath(lib_dir, p_root)}"
                                    ),
                                    risk=RiskLevel.HIGH,
                                    is_symlink=is_sym,
                                    symlink_target=raw_sym,
                                    abi=abi,
                                    custom_rom_rel=_rom_rel_path(part, p_root, lfull),
                                )

                # Accumulate hints
                all_hal_hints.update(insp.hal_hints)
                all_prop_hints.update(insp.prop_hints)
                all_config_hints.update(insp.config_path_hints)
                all_feature_hints.update(insp.feature_hints)
                for lh in insp.dex_lib_hints:
                    all_dex_libs.setdefault(lh, []).append(fname)

                # Transitively enqueue <uses-library> JARs
                for ul in m.uses_libraries:
                    for cand_jar in (f"{ul.lower()}.jar",):
                        for jp, jroot, jfull in src_idx.jars_by_name.get(cand_jar, []):
                            if os.path.abspath(jfull) not in seen_apk_paths:
                                queue.append((jp, jroot, jfull, "FRAMEWORK_JAR", fname, f"<uses-library name=\"{ul}\">"))

                # Transitively enqueue <uses-native-library>
                for unl in m.uses_native_libraries:
                    lib_key = unl if unl.endswith(".so") else f"{unl}.so"
                    all_dex_libs.setdefault(lib_key, []).append(f"{fname} (uses-native-library)")

                # Transitively enqueue resource/companion APKs from resources.arsc
                for arsc_pkg in insp.arsc_packages:
                    low_pkg = arsc_pkg.lower()
                    if low_pkg == (m.package_name or "").lower() or low_pkg == "android":
                        continue
                    for ap, aroot, afull in pkg_to_apks.get(low_pkg, []):
                        if os.path.abspath(afull) not in seen_apk_paths:
                            cat = "FRAMEWORK_RES_APK" if "res" in os.path.basename(afull).lower() else "MIUI_COMPANION_APK"
                            queue.append((ap, aroot, afull, cat, fname, f"Package resources.arsc : {arsc_pkg}"))

                # Transitively enqueue companion APKs by custom permission / provider / intent / dex pkg hint
                if category in ("CAMERA_APK", "MIUI_COMPANION_APK"):
                    for perm in m.permissions:
                        if perm.startswith(("com.miui.", "com.xiaomi.", "miui.")):
                            for ap, aroot, afull in perm_def_to_apks.get(perm.lower(), []):
                                if os.path.abspath(afull) not in seen_apk_paths:
                                    queue.append((ap, aroot, afull, "MIUI_COMPANION_APK", fname, f"Permission : {perm}"))
                    for pkg_hint in insp.dex_pkg_hints:
                        lp = pkg_hint.lower()
                        for ap, aroot, afull in pkg_to_apks.get(lp, []):
                            if os.path.abspath(afull) not in seen_apk_paths:
                                queue.append((ap, aroot, afull, "MIUI_COMPANION_APK", fname, f"Référence DEX : {pkg_hint}"))
                    for act in m.intent_actions:
                        if act.startswith(("com.miui.", "com.xiaomi.", "miui.")):
                            for ap, aroot, afull in action_to_apks.get(act.lower(), []):
                                if os.path.abspath(afull) not in seen_apk_paths:
                                    queue.append((ap, aroot, afull, "MIUI_COMPANION_APK", fname, f"Intent action : {act}"))

        # Layer 2: Deep camera scan (vendor/lib64/camera, rfsa/adsp, etc/camera, device_features, codecs, overlays)
        report_progress(58, "Scan caméra profond (capteurs, DSP/Hexagon, tuning, device_features, overlays)…")
        check_cancel()
        device_flags: List[str] = []

        for part in ("vendor", "odm", "system", "product", "system_ext", "mi_ext"):
            p_root = source.partitions.get(part)
            if not p_root:
                continue

            # Camera plugin/sensor libs
            for sub in ("lib64/camera", "lib/camera", "lib64/rfsa/adsp", "lib/rfsa/adsp"):
                d_path = os.path.join(p_root, sub)
                if not os.path.isdir(d_path):
                    continue
                is_dsp = "rfsa" in sub
                kind = DependencyKind.DSP_FIRMWARE if is_dsp else DependencyKind.SENSOR_MODULE
                for dirpath, _, filenames in os.walk(d_path):
                    for fn in filenames:
                        low = fn.lower()
                        if is_dsp and not low.endswith((".so", ".bin", ".mbn", ".elf")):
                            continue
                        if not is_dsp and not low.endswith(".so"):
                            continue
                        if is_opposite_soc(fn, target_soc):
                            noise_count += 1
                            continue
                        if is_unrelated_oem_config(fn, source_oem):
                            noise_count += 1
                            continue
                        full = os.path.join(dirpath, fn)
                        add_record(
                            name=fn,
                            layer=AnalysisLayer.ELF_LIB,
                            kind=kind,
                            partition=part,
                            part_root=p_root,
                            src_path=full,
                            required_by="Deep Camera Scan",
                            discovery_reason=f"Brique matériel/capteur dans {part}/{sub}",
                            risk=RiskLevel.HIGH if not is_dsp else RiskLevel.MEDIUM,
                            abi="arm64-v8a" if "lib64" in sub else "armeabi-v7a",
                        )

            # Camera configs, tuning & device_features
            for sub, kind in (
                ("etc/camera", DependencyKind.TUNING_DATA),
                ("etc/device_features", DependencyKind.DEVICE_FEATURE_XML),
            ):
                d_path = os.path.join(p_root, sub)
                if not os.path.isdir(d_path):
                    continue
                for dirpath, _, filenames in os.walk(d_path):
                    for fn in filenames:
                        if is_unrelated_oem_config(fn, source_oem):
                            noise_count += 1
                            continue
                        full = os.path.join(dirpath, fn)
                        if kind == DependencyKind.DEVICE_FEATURE_XML and fn.lower().endswith(".xml"):
                            try:
                                txt = Path(full).read_text(encoding="utf-8", errors="ignore")
                                for fl in parse_camera_flags(txt):
                                    flag_str = f"{fl.name}={fl.value}"
                                    if flag_str not in device_flags:
                                        device_flags.append(flag_str)
                            except OSError:
                                pass
                        add_record(
                            name=fn,
                            layer=AnalysisLayer.CONFIG_XML,
                            kind=kind,
                            partition=part,
                            part_root=p_root,
                            src_path=full,
                            required_by="Deep Camera Scan",
                            discovery_reason=f"Configuration caméra dans {part}/{sub}",
                            risk=RiskLevel.MEDIUM,
                        )

            # Media codecs / profiles
            etc_dir = os.path.join(p_root, "etc")
            if os.path.isdir(etc_dir):
                for fn in os.listdir(etc_dir):
                    low = fn.lower()
                    if low.startswith(("media_codecs", "media_profiles")) and low.endswith(".xml"):
                        full = os.path.join(etc_dir, fn)
                        add_record(
                            name=fn,
                            layer=AnalysisLayer.CONFIG_XML,
                            kind=DependencyKind.MEDIA_CODEC,
                            partition=part,
                            part_root=p_root,
                            src_path=full,
                            required_by="Deep Camera Scan",
                            discovery_reason="Profil vidéo / codec matériel caméra",
                            risk=RiskLevel.MEDIUM,
                        )

        # RRO overlays referencing camera/miui
        for part, p_root, full in src_idx.overlay_apks:
            fn = os.path.basename(full)
            low = fn.lower()
            if any(t in low for t in ("camera", "miui", "framework", "xiaomi")):
                if is_unrelated_oem_config(fn, source_oem):
                    noise_count += 1
                    continue
                add_record(
                    name=fn,
                    layer=AnalysisLayer.CONFIG_XML,
                    kind=DependencyKind.OVERLAY_RRO,
                    partition=part,
                    part_root=p_root,
                    src_path=full,
                    required_by="Deep Camera Scan",
                    discovery_reason="Overlay RRO caméra / MIUI",
                    risk=RiskLevel.LOW,
                )

        # Layer 3: Full ELF DT_NEEDED graph resolution (incl. DEX native lib hints)
        report_progress(68, "Résolution du graphe récursif ELF / DT_NEEDED…")
        check_cancel()
        elf_queue: deque[Tuple[str, str]] = deque()
        processed_elf_paths: Set[str] = set()

        # Seed from existing native records (sibling libs, sensor modules, camera plugins)
        for rec in list(records_by_rel.values()):
            if rec.kind in (DependencyKind.SIBLING_LIB, DependencyKind.SENSOR_MODULE, DependencyKind.NATIVE_PLUGIN):
                if rec.source_path and os.path.isfile(rec.source_path):
                    elf_queue.append((rec.source_path, rec.name))

        # Seed from valid DEX native lib hints
        for lib_name, requesters in sorted(all_dex_libs.items()):
            if not is_plausible_native_lib_name(lib_name):
                noise_count += 1
                continue
            if is_opposite_soc(lib_name, target_soc):
                noise_count += 1
                continue
            if lib_name in _EXTERNAL_SYSTEM_LIBS or lib_name in bundled_lib_names:
                continue
            hits = src_idx.libs_by_name.get(lib_name, [])
            if hits:
                # Prefer arm64-v8a
                hits_sorted = sorted(hits, key=lambda h: (0 if h[0] == "arm64-v8a" else 1, h[1]))
                abi, part, p_root, lfull, is_sym, real_src = hits_sorted[0]
                rec = add_record(
                    name=lib_name,
                    layer=AnalysisLayer.ELF_LIB,
                    kind=DependencyKind.ELF_LIBRARY,
                    partition=part,
                    part_root=p_root,
                    src_path=real_src,
                    required_by=", ".join(requesters[:3]),
                    discovery_reason="Référencée dans le bytecode DEX / uses-native-library",
                    risk=RiskLevel.HIGH,
                    is_symlink=is_sym,
                    abi=abi,
                    custom_rom_rel=_rom_rel_path(part, p_root, lfull),
                )
                if rec and real_src and os.path.isfile(real_src):
                    elf_queue.append((real_src, lib_name))

        # Also add camera-named libs present in source lib64/lib
        for lib_name, hits in src_idx.libs_by_name.items():
            low = lib_name.lower()
            if not any(t in low for t in ("mialgo", "miuicamera", "camera_algoup", "arcsoft_cam", "xiaomi_cam", "camx")):
                continue
            if is_opposite_soc(lib_name, target_soc) or is_unrelated_oem_config(lib_name, source_oem):
                noise_count += 1
                continue
            if lib_name in bundled_lib_names:
                continue
            hits_sorted = sorted(hits, key=lambda h: (0 if h[0] == "arm64-v8a" else 1, h[1]))
            abi, part, p_root, lfull, is_sym, real_src = hits_sorted[0]
            rec = add_record(
                name=lib_name,
                layer=AnalysisLayer.ELF_LIB,
                kind=DependencyKind.NATIVE_PLUGIN,
                partition=part,
                part_root=p_root,
                src_path=real_src,
                required_by="Deep Camera Scan",
                discovery_reason="Bibliothèque algorithmique caméra MIUI",
                risk=RiskLevel.HIGH,
                is_symlink=is_sym,
                abi=abi,
                custom_rom_rel=_rom_rel_path(part, p_root, lfull),
            )
            if rec and real_src and os.path.isfile(real_src):
                elf_queue.append((real_src, lib_name))

        max_elf_nodes = 1500
        while elf_queue and len(processed_elf_paths) < max_elf_nodes:
            check_cancel()
            elf_path, parent_name = elf_queue.popleft()
            abs_p = os.path.abspath(elf_path)
            if abs_p in processed_elf_paths:
                continue
            processed_elf_paths.add(abs_p)

            meta = parse_elf_file(elf_path)
            if not meta.is_valid:
                continue

            # Store DT_NEEDED on matching record(s)
            for rec in records_by_rel.values():
                if rec.source_path and os.path.abspath(rec.source_path) == abs_p:
                    rec.dt_needed = meta.needed

            for needed_lib in meta.needed:
                if needed_lib in _EXTERNAL_SYSTEM_LIBS or needed_lib in bundled_lib_names:
                    continue
                if is_opposite_soc(needed_lib, target_soc):
                    noise_count += 1
                    continue
                # Already present on target?
                tgt_hits = tgt_idx.libs_by_name.get(needed_lib, [])
                src_hits = src_idx.libs_by_name.get(needed_lib, [])
                if src_hits:
                    preferred = sorted(
                        src_hits,
                        key=lambda h: (0 if h[0] == meta.abi else 1, h[1]),
                    )[0]
                    abi, part, p_root, lfull, is_sym, real_src = preferred
                    rec = add_record(
                        name=needed_lib,
                        layer=AnalysisLayer.ELF_LIB,
                        kind=DependencyKind.ELF_LIBRARY,
                        partition=part,
                        part_root=p_root,
                        src_path=real_src,
                        required_by=parent_name,
                        discovery_reason=f"Dépendance DT_NEEDED de {parent_name}",
                        risk=RiskLevel.HIGH,
                        is_symlink=is_sym,
                        abi=abi,
                        custom_rom_rel=_rom_rel_path(part, p_root, lfull),
                    )
                    if rec and real_src and os.path.isfile(real_src) and os.path.abspath(real_src) not in processed_elf_paths:
                        elf_queue.append((real_src, needed_lib))
                elif not tgt_hits:
                    # Missing critical DT_NEEDED nowhere in source OR target
                    v_rel = f"system/lib64/{needed_lib}" if meta.is_64bit else f"system/lib/{needed_lib}"
                    if v_rel.lower() not in records_by_rel:
                        se_ctx, se_src = resolve_se_context(target, source, v_rel)
                        records_by_rel[v_rel.lower()] = DependencyRecord(
                            id=f"MISSING_ELF:{v_rel}",
                            name=needed_lib,
                            layer=AnalysisLayer.ELF_LIB,
                            kind=DependencyKind.ELF_LIBRARY,
                            status=MatchStatus.CRITICAL_CONFLICT,
                            risk=RiskLevel.CRITICAL,
                            partition="system",
                            magisk_rel_path=v_rel,
                            rom_rel_path=v_rel,
                            abi=meta.abi,
                            se_context=se_ctx,
                            se_context_source=se_src,
                            required_by=[parent_name],
                            discovery_reason=f"DT_NEEDED requis par {parent_name} mais introuvable",
                            note="Bibliothèque ELF absente de la source et de la cible.",
                        )

        # Layer 4: VINTF manifests, camera HAL binaries & init.rc
        report_progress(79, "Analyse VINTF, binaires HAL caméra et scripts init.rc…")
        check_cancel()
        for part in ("vendor", "odm", "system_ext", "product", "system"):
            p_root = source.partitions.get(part)
            if not p_root:
                continue

            vintf_dir = os.path.join(p_root, "etc", "vintf")
            if os.path.isdir(vintf_dir):
                for dirpath, _, filenames in os.walk(vintf_dir):
                    for fn in filenames:
                        if not fn.lower().endswith(".xml"):
                            continue
                        full = os.path.join(dirpath, fn)
                        try:
                            text = Path(full).read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue
                        hals = parse_manifest_xml(text)
                        cam_hals = [h for h in hals if vintf_is_cam_hal(h.name)]
                        if cam_hals or any(k in fn.lower() for k in ("camera", "cam", "mialgo", "campostproc")):
                            hal_desc = ", ".join(h.name for h in cam_hals[:3])
                            add_record(
                                name=fn,
                                layer=AnalysisLayer.VINTF_HAL,
                                kind=DependencyKind.VINTF_MANIFEST,
                                partition=part,
                                part_root=p_root,
                                src_path=full,
                                required_by="VINTF",
                                discovery_reason=f"HAL caméra VINTF : {hal_desc or fn}",
                                risk=RiskLevel.HIGH,
                                note=f"HAL(s) : {hal_desc}" if hal_desc else "",
                            )

            bin_hw = os.path.join(p_root, "bin", "hw")
            if os.path.isdir(bin_hw):
                for fn in os.listdir(bin_hw):
                    if not is_camera_relevant_hal(fn):
                        continue
                    if is_opposite_soc(fn, target_soc):
                        noise_count += 1
                        continue
                    full = os.path.join(bin_hw, fn)
                    if os.path.isfile(full):
                        add_record(
                            name=fn,
                            layer=AnalysisLayer.VINTF_HAL,
                            kind=DependencyKind.HW_BINARY,
                            partition=part,
                            part_root=p_root,
                            src_path=full,
                            required_by="HAL Service",
                            discovery_reason="Binaire service HAL caméra",
                            risk=RiskLevel.HIGH,
                        )

            init_dir = os.path.join(p_root, "etc", "init")
            if os.path.isdir(init_dir):
                for fn in os.listdir(init_dir):
                    if not fn.lower().endswith(".rc"):
                        continue
                    if not is_camera_relevant_hal(fn):
                        continue
                    if is_opposite_soc(fn, target_soc):
                        noise_count += 1
                        continue
                    full = os.path.join(init_dir, fn)
                    add_record(
                        name=fn,
                        layer=AnalysisLayer.VINTF_HAL,
                        kind=DependencyKind.INIT_RC,
                        partition=part,
                        part_root=p_root,
                        src_path=full,
                        required_by="HAL Service",
                        discovery_reason="Script d'initialisation init.rc caméra",
                        risk=RiskLevel.MEDIUM,
                    )

        # Layer 5: permissions, default-permissions, sysconfig, public.libraries*.txt + offline privapp synthesis
        report_progress(86, "Scan permissions, sysconfig, public.libraries et synthèse privapp…")
        check_cancel()
        covered_priv_pkgs: Set[str] = set()
        for part in ("system", "system_ext", "product", "odm", "vendor", "mi_ext"):
            p_root = source.partitions.get(part)
            if not p_root:
                continue
            for sub, kind in (
                ("etc/permissions", DependencyKind.PRIVAPP_PERMISSION),
                ("etc/default-permissions", DependencyKind.PRIVAPP_PERMISSION),
                ("etc/sysconfig", DependencyKind.SYSCONFIG),
                ("etc", DependencyKind.PUBLIC_LIBRARIES),
            ):
                d_path = os.path.join(p_root, sub)
                if not os.path.isdir(d_path):
                    continue
                for fn in os.listdir(d_path):
                    low = fn.lower()
                    if kind == DependencyKind.PUBLIC_LIBRARIES:
                        if not (low.startswith("public.libraries") and low.endswith(".txt")):
                            continue
                    elif not low.endswith(".xml"):
                        continue
                    if is_unrelated_oem_config(fn, source_oem):
                        noise_count += 1
                        continue
                    if kind != DependencyKind.PUBLIC_LIBRARIES and not any(t in low for t in ("camera", "miui", "xiaomi", "privapp", "mialgo")):
                        continue
                    full = os.path.join(d_path, fn)
                    if not os.path.isfile(full):
                        continue
                    if kind == DependencyKind.PRIVAPP_PERMISSION:
                        try:
                            txt = Path(full).read_text(encoding="utf-8", errors="ignore")
                            for pkg in _extract_pkg_from_xml_text(txt):
                                covered_priv_pkgs.add(pkg.lower())
                        except OSError:
                            pass
                    add_record(
                        name=fn,
                        layer=AnalysisLayer.CONFIG_XML,
                        kind=kind,
                        partition=part,
                        part_root=p_root,
                        src_path=full,
                        required_by="Configuration système",
                        discovery_reason=f"Fichier système {part}/{sub}/{fn}",
                        risk=RiskLevel.MEDIUM,
                    )

        # Synthesize missing privapp-permissions-<pkg>.xml offline for privileged MIUI/camera APKs
        from ..exporter.script_generator import generate_privapp_permissions_xml, populate_report_scripts

        for prof in apk_profiles:
            if not prof.is_privileged or not prof.package_name:
                continue
            if prof.package_name.lower() in covered_priv_pkgs:
                continue
            priv_perms = [p for p in prof.permissions if p.startswith("android.permission.") or p.startswith("com.miui.") or p.startswith("com.xiaomi.")]
            if not priv_perms:
                continue
            xml_content = generate_privapp_permissions_xml(prof.package_name, priv_perms)
            safe_pkg = re.sub(r"[^a-zA-Z0-9._-]", "_", prof.package_name)
            rel_xml = f"system/etc/permissions/privapp-permissions-{safe_pkg}.xml"
            add_record(
                name=f"privapp-permissions-{safe_pkg}.xml",
                layer=AnalysisLayer.CONFIG_XML,
                kind=DependencyKind.PRIVAPP_PERMISSION,
                partition="system",
                part_root=source.partitions.get("system", source.root_path),
                src_path="",
                required_by=prof.package_name,
                discovery_reason="Synthèse hors-ligne privapp-permissions (absent dans la source)",
                risk=RiskLevel.HIGH,
                note="Généré automatiquement hors-ligne pour éviter les SecurityException au boot.",
                virtual_content=xml_content,
                custom_rom_rel=rel_xml,
            )

        # Multi-lens & camera system properties (membership-aware merge)
        for prop_key in _AUX_PROPS:
            s_val = source.build_props.get(prop_key, "").strip()
            t_val = target.build_props.get(prop_key, "").strip()
            if not s_val:
                continue
            if prop_key in ("vendor.camera.aux.packagelist", "persist.vendor.camera.privapp.list", "persist.camera.privapp.list"):
                t_items = [x.strip() for x in t_val.split(",") if x.strip()]
                s_items = [x.strip() for x in s_val.split(",") if x.strip()]
                merged = list(t_items)
                for item in s_items:
                    if item not in merged:
                        merged.append(item)
                if "com.android.camera" not in merged:
                    merged.append("com.android.camera")
                merged_val = ",".join(merged)
                if merged_val == t_val:
                    continue
                note = f"Fusionné : {t_val or '(vide)'} → {merged_val}"
            else:
                if s_val == t_val:
                    continue
                merged_val = s_val
                note = f"Source : {s_val} | Cible : {t_val or '(absent)'}"

            rel_prop = f"__props__/{prop_key}"
            records_by_rel[rel_prop.lower()] = DependencyRecord(
                id=f"PROP:{prop_key}",
                name=f"{prop_key}={merged_val}",
                layer=AnalysisLayer.CONFIG_XML,
                kind=DependencyKind.SYSTEM_PROP,
                status=MatchStatus.MISSING if not t_val else MatchStatus.MISMATCH,
                risk=RiskLevel.MEDIUM,
                partition="vendor" if "vendor." in prop_key else "system",
                magisk_rel_path="",
                rom_rel_path=rel_prop,
                se_context="u:object_r:default_prop:s0",
                se_context_source="Système",
                required_by="Multi-Lens / Camera Props",
                discovery_reason="Propriété système caméra / multi-capteurs",
                note=note,
            )

        # Sort dependencies by status priority then layer then name
        all_deps = sorted(
            records_by_rel.values(),
            key=lambda d: (d.status.priority, d.layer.value, d.name.lower()),
        )

        # Layer 6: Factual Decision Engine
        report_progress(92, "Évaluation factuelle anti-bootloop et génération des scripts/patchs…")
        report = evaluate_porting(
            source=source,
            target=target,
            mode=config.extraction_mode,
            apk_profiles=apk_profiles,
            deps=all_deps,
            warnings=warnings,
            noise_count=noise_count,
            transitive_passes=transitive_passes,
        )
        report.created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        report.device_feature_flags = sorted(set(device_flags))
        report.feature_diagnostics = build_feature_diagnostics(
            all_deps, report.device_feature_flags, source.build_props
        )
        populate_report_scripts(report, config, target)
        report_progress(100, f"Analyse terminée : {len(all_deps)} élément(s), {len(apk_profiles)} APK/JAR, score {report.readiness_score}/100.")
        return report
