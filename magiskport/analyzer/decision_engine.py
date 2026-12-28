from __future__ import annotations

import os
import re
from collections import defaultdict
from typing import Dict, List, Sequence, Tuple

from ..mio_kitchen import lookup_file_context
from ..models import (
    AnalysisLayer,
    ApkPackageProfile,
    BootloopVerdict,
    DependencyKind,
    DependencyRecord,
    ExportDisposition,
    ExtractionMode,
    MatchStatus,
    PortingReport,
    RiskLevel,
    RomProject,
    SocFamily,
    TargetOem,
)

_DATA_BAD_CONTEXTS = ("system_data_file", "app_data_file", "unlabeled", "data_file")

_CORE_PROTECTED_JARS = {
    "org.apache.http.legacy.jar",
    "framework.jar",
    "services.jar",
    "ext.jar",
    "core-oj.jar",
    "core-libart.jar",
    "telephony-common.jar",
    "voip-common.jar",
    "ims-common.jar",
    "conscrypt.jar",
    "okhttp.jar",
    "bouncycastle.jar",
    "android.hidl.base-v1.0-java.jar",
    "android.hidl.manager-v1.0-java.jar",
}

_PROTECTED_CORE_LIBS = {
    "libc.so",
    "libc++.so",
    "libm.so",
    "libdl.so",
    "liblog.so",
    "libz.so",
    "libutils.so",
    "libcutils.so",
    "libbase.so",
    "libbinder.so",
    "libbinder_ndk.so",
    "libhidlbase.so",
    "libhwbinder.so",
    "libui.so",
    "libgui.so",
    "libEGL.so",
    "libGLESv2.so",
    "libGLESv3.so",
    "libvulkan.so",
    "libandroid_runtime.so",
    "libnativewindow.so",
    "libhardware.so",
    "libcamera_client.so",
    "libcamera_metadata.so",
    "libmediandk.so",
    "libvndksupport.so",
}

_UNRELATED_OEM_TOKENS = (
    "samsung",
    "knox",
    "oneui",
    "quram",
    "polarr",
    "sem_",
    "sec_",
    "sec-",
    "scloud",
    "bixby",
    "huawei",
    "hwcamera",
    "hisi",
    "kirin",
    "oppo",
    "coloros",
    "oplus",
    "realme",
    "vivo",
    "funtouch",
)

_MTK_TOKENS = ("_mtk", "mtk_", "libmtk", "mt68", "mt67", "mt69", "apu_", "_apu", "mnn_mtk", "isp_mtk", "dimensity", "helio")
_QCOM_TOKENS = ("_qcom", "qti", "camx", "chi_", "snpe", "cdsp", "adsp", "hexagon", "chromatix", "sm6", "sm7", "sm8", "sdm")


def detect_soc_family(project: RomProject) -> SocFamily:
    blob = " ".join([
        project.platform,
        project.build_props.get("ro.board.platform", ""),
        project.build_props.get("ro.hardware", ""),
        project.build_props.get("ro.hardware.chipname", ""),
        project.build_props.get("ro.soc.manufacturer", ""),
        project.build_props.get("ro.product.board", ""),
    ]).lower()

    if any(t in blob for t in ("qcom", "qti", "sm6", "sm7", "sm8", "sdm", "kona", "lito", "lahaina", "taro", "kalama", "sm6150", "bengal", "atoll", "trinket", "msmnile", "snapdragon")):
        return SocFamily.QUALCOMM
    if any(t in blob for t in ("mt6", "mt8", "mediatek", "mtk", "dimensity", "helio")):
        return SocFamily.MEDIATEK
    if any(t in blob for t in ("exynos", "universal9", "universal8", "s5e")):
        return SocFamily.EXYNOS
    if any(t in blob for t in ("tensor", "gs101", "gs201", "zuma")):
        return SocFamily.TENSOR
    return SocFamily.UNKNOWN


def detect_target_oem(project: RomProject) -> TargetOem:
    blob = " ".join([
        project.brand,
        project.model,
        project.build_props.get("ro.product.manufacturer", ""),
        project.build_props.get("ro.build.fingerprint", ""),
    ]).lower()
    if any(t in blob for t in ("xiaomi", "redmi", "poco", "miui", "hyperos")):
        return TargetOem.XIAOMI
    if any(t in blob for t in ("samsung", "oneui")):
        return TargetOem.SAMSUNG
    if any(t in blob for t in ("oppo", "realme", "oneplus", "oplus")):
        return TargetOem.OPPO_REALME
    if any(t in blob for t in ("huawei", "honor")):
        return TargetOem.HUAWEI
    return TargetOem.GENERIC


def is_same_platform(source: RomProject, target: RomProject) -> bool:
    sp = source.platform.strip().lower()
    tp = target.platform.strip().lower()
    sd = source.device.strip().lower()
    td = target.device.strip().lower()
    if sd and td and sd == td:
        return True
    if sp and tp and sp == tp:
        return True
    ssoc = detect_soc_family(source)
    tsoc = detect_soc_family(target)
    return ssoc != SocFamily.UNKNOWN and ssoc == tsoc


def is_opposite_soc(filename_or_path: str, target_soc: SocFamily) -> bool:
    low = filename_or_path.lower()
    if target_soc == SocFamily.QUALCOMM:
        return any(tok in low for tok in _MTK_TOKENS)
    if target_soc == SocFamily.MEDIATEK:
        return any(tok in low for tok in _QCOM_TOKENS)
    return False


def is_unrelated_oem_config(filename_or_path: str, source_oem: TargetOem) -> bool:
    low = filename_or_path.lower()
    if source_oem == TargetOem.XIAOMI:
        return any(tok in low for tok in _UNRELATED_OEM_TOKENS)
    if source_oem == TargetOem.SAMSUNG:
        return any(tok in low for tok in ("huawei", "kirin", "coloros", "oplus", "vivo"))
    return False


def is_camera_relevant_hal(filename_or_path: str) -> bool:
    low = filename_or_path.lower()
    if any(t in low for t in ("camera", "camx", "campostproc", "bgservice", "mialgo", "quickcamera", "lens", "isp", "miuicamera", "media.c2", "media.omx")):
        return True
    if "xiaomi" in low and any(t in low for t in ("cam", "photo", "mialgo", "fx", "displayfeature", "mlfeature")):
        return True
    return False


def clean_selinux_display_name(ctx: str) -> str:
    c = (ctx or "").strip()
    if not c:
        return "u:object_r:system_file:s0"
    if any(bad in c for bad in _DATA_BAD_CONTEXTS):
        return "u:object_r:system_file:s0"
    return c


def canonical_se_context(rom_rel_path: str, file_mode: str = "0644") -> str:
    p = "/" + rom_rel_path.strip("/")
    low = p.lower()
    is_vendor = low.startswith("/vendor/") or low.startswith("/odm/")

    if is_vendor:
        if "/bin/hw/" in low or ("/bin/" in low and file_mode in ("0755", "0750")):
            if "camera" in low or "cam" in low or "mialgo" in low:
                return "u:object_r:hal_camera_default_exec:s0"
            return "u:object_r:vendor_file:s0"
        if "/lib64/rfsa/" in low or "/lib/rfsa/" in low:
            return "u:object_r:vendor_adsprpcd_file:s0"
        if "/etc/selinux/" in low:
            return "u:object_r:vendor_configs_file:s0"
        if "/etc/vintf/" in low or "/etc/init/" in low or "/etc/camera/" in low or "/etc/" in low:
            return "u:object_r:vendor_configs_file:s0"
        if "/lib64/hw/" in low or "/lib/hw/" in low or "/lib64/camera/" in low or "/lib/camera/" in low:
            return "u:object_r:same_process_hal_file:s0"
        if "/lib64/" in low or "/lib/" in low:
            return "u:object_r:vendor_file:s0"
        if "/overlay/" in low:
            return "u:object_r:vendor_overlay_file:s0"
        return "u:object_r:vendor_file:s0"

    if "/bin/" in low and file_mode in ("0755", "0750"):
        return "u:object_r:system_file:s0"
    if "/lib64/" in low or "/lib/" in low or "/framework/" in low:
        return "u:object_r:system_lib_file:s0" if low.endswith(".so") else "u:object_r:system_file:s0"
    return "u:object_r:system_file:s0"


def resolve_se_context(
    target: RomProject,
    source: RomProject,
    rom_rel_path: str,
    raw_context: str = "",
    file_mode: str = "0644",
) -> Tuple[str, str]:
    """Return (context, source_label) with strict priority: target MIO -> source MIO -> canonical Android."""
    # 1. Target MIO Kitchen file_contexts
    if target.has_file_contexts:
        t_ctx = lookup_file_context(target, rom_rel_path)
        if t_ctx and not any(bad in t_ctx for bad in _DATA_BAD_CONTEXTS):
            return t_ctx, "MIO cible"

    # 2. Source MIO Kitchen file_contexts
    if source.has_file_contexts:
        s_ctx = lookup_file_context(source, rom_rel_path)
        if s_ctx and not any(bad in s_ctx for bad in _DATA_BAD_CONTEXTS):
            return s_ctx, "MIO source"

    # 3. Caller-provided non-/data hint
    if raw_context and not any(bad in raw_context for bad in _DATA_BAD_CONTEXTS):
        return raw_context, "Hint vérifié"

    # 4. Canonical Android policy context (never /data!)
    return canonical_se_context(rom_rel_path, file_mode=file_mode), "Canonique Android"


def classify_apk_role(profile: ApkPackageProfile) -> Tuple[str, str, str]:
    """Return (role_label, role_description, criticality) for MIUI/framework APKs and JARs."""
    fname = profile.rel_path.rsplit("/", 1)[-1].lower()
    pkg = profile.package_name.lower()

    if profile.category == "FRAMEWORK_JAR":
        if "zxing" in fname:
            return (
                "Scanner QR / Codes-barres",
                "Bibliothèque Java ZXing requise par MiuiCamera pour la lecture QR et documents.",
                "REQUIS",
            )
        if "cloud-common" in fname or "micloud" in fname:
            return (
                "Services MiCloud communs",
                "Classes Java partagées appelées par les APKs MIUI (galerie, synchronisation, caméra).",
                "REQUIS",
            )
        if "miui" in fname or "hyperos" in fname:
            return (
                "Framework Java MIUI",
                "Couche framework MIUI/HyperOS exposant les API internes attendues par MiuiCamera.",
                "CRITIQUE",
            )
        if fname in _CORE_PROTECTED_JARS:
            return (
                "Framework Android noyau (protégé)",
                "JAR système sensible : extrait en reference_only par défaut pour éviter un bootloop ART.",
                "PROTÉGÉ",
            )
        return (
            "Bibliothèque framework JAR",
            "JAR système référencé par <uses-library> ou par le bytecode DEX de MiuiCamera.",
            "REQUIS",
        )

    if "miuicam" in fname or pkg == "com.android.camera":
        return (
            "Application caméra principale",
            "APK MiuiCamera / HyperOS Camera centrale orchestrant les capteurs, modes et pipelines photo/vidéo.",
            "CRITIQUE",
        )
    if fname == "miui.apk" or pkg == "com.miui.core":
        return (
            "Noyau MIUI (com.miui.core)",
            "Fournit le runtime MIUI, les thèmes de base et souvent des libs natives (app/miui/lib) + symlinks.",
            "CRITIQUE",
        )
    if "miuicamera-res" in fname or "camera-res" in fname:
        return (
            "Ressources MiuiCamera",
            "APK de ressources dédiées (chaînes, icônes, layouts). Vérifier toute collision avec com.miui.core.",
            "REQUIS",
        )
    if "miui-framework-res" in fname or "framework-miui-res" in fname:
        return (
            "Ressources framework MIUI",
            "Table de ressources R/styles/dimensions partagée par tous les composants MIUI.",
            "CRITIQUE",
        )
    if "framework-ext-res" in fname or "ext-res" in fname:
        return (
            "Ressources framework étendues",
            "Extensions de ressources système référencées par MiuiCamera et les services MIUI.",
            "REQUIS",
        )
    if "miuisystem" in fname or pkg == "com.miui.system":
        return (
            "Framework système MIUI",
            "Bibliothèques système MIUI et ponts JNI/ressources indispensables au démarrage sans crash.",
            "CRITIQUE",
        )
    if "parallel" in fname or "campostproc" in fname or "mialgo" in fname:
        return (
            "Traitement parallèle caméra",
            "Service de post-traitement asynchrone (HDR, Portrait, Super Night, bokeh logiciel).",
            "REQUIS",
        )
    if "mimoji" in fname or "avatar" in fname:
        return (
            "Module Mimoji / AR",
            "Extension optionnelle de réalité augmentée / avatars 3D intégrée aux modes caméra.",
            "OPTIONNEL",
        )
    if "scanner" in fname or "doc" in fname or "ocr" in fname:
        return (
            "Module Scanner / Documents",
            "Outil compagnon appelé par MiuiCamera pour la numérisation de documents et codes QR.",
            "OPTIONNEL",
        )
    if "gallery" in fname or "mediaeditor" in fname or "photoviewer" in fname:
        return (
            "Galerie / Éditeur média MIUI",
            "Cible des intents de prévisualisation photo/vidéo, filtres et édition depuis MiuiCamera.",
            "REQUIS",
        )
    return (
        "APK compagne MIUI",
        "APK référencée transitivement par le manifeste, resources.arsc ou le bytecode DEX de la caméra.",
        "REQUIS",
    )


def _is_target_protected_core(dep: DependencyRecord) -> bool:
    fname = dep.name.lower()
    low = dep.rom_rel_path.lower()
    if dep.kind == DependencyKind.FRAMEWORK_JAR and fname in _CORE_PROTECTED_JARS:
        return True
    if dep.kind in (DependencyKind.ELF_LIBRARY, DependencyKind.SIBLING_LIB) and fname in _PROTECTED_CORE_LIBS:
        return True
    if dep.kind == DependencyKind.HW_BINARY and any(t in low for t in ("surfaceflinger", "servicemanager", "audioserver", "mediaserver")):
        return True
    if dep.kind == DependencyKind.MEDIA_CODEC and "media_codecs.xml" == fname:
        return True
    return False


def evaluate_porting(
    source: RomProject,
    target: RomProject,
    mode: ExtractionMode,
    apk_profiles: List[ApkPackageProfile],
    deps: List[DependencyRecord],
    warnings: List[str],
    noise_count: int,
    transitive_passes: int,
) -> PortingReport:
    ssoc = detect_soc_family(source)
    tsoc = detect_soc_family(target)
    soem = detect_target_oem(source)
    toem = detect_target_oem(target)
    same_plat = is_same_platform(source, target)

    # Detect duplicate packageName collisions among discovered APKs
    pkg_map: Dict[str, List[ApkPackageProfile]] = defaultdict(list)
    for prof in apk_profiles:
        if prof.package_name and prof.category != "FRAMEWORK_JAR":
            pkg_map[prof.package_name].append(prof)

    collisions: List[str] = []
    auto_isolated_apks: Dict[str, str] = {}
    for pkg_name, profs in pkg_map.items():
        if len(profs) > 1:
            # Prefer canonical primary APKs (e.g. miui.apk / MiuiCamera.apk / priv-app) over secondary *-res duplicates
            ranked = sorted(
                profs,
                key=lambda p: (
                    0 if os.path.basename(p.rel_path).lower() in ("miui.apk", "miuicamera.apk") else 1,
                    0 if p.is_privileged else 1,
                    1 if "-res" in os.path.basename(p.rel_path).lower() else 0,
                    len(p.rel_path),
                ),
            )
            winner = ranked[0]
            losers = ranked[1:]
            winner_name = os.path.basename(winner.rel_path)
            loser_names = ", ".join(os.path.basename(p.rel_path) for p in losers)
            msg = (
                f"Collision packageName '{pkg_name}' résolue automatiquement : "
                f"'{winner_name}' conservé actif, doublon(s) '{loser_names}' isolé(s) dans reference_only/ (anti-crash)."
            )
            collisions.append(msg)
            winner.collision_warning = f"Actif principal (prioritaire pour {pkg_name}) face à {loser_names}"
            for lp in losers:
                lp.collision_warning = msg
                auto_isolated_apks[lp.rel_path.lower()] = (
                    f"Doublon de packageName '{pkg_name}' : '{winner_name}' est conservé actif pour éviter un crash PackageManager."
                )

    # Decide ExportDisposition & anti-bootloop protection for every record
    protected_count = 0
    critical_count = 0
    missing_count = 0
    mismatch_count = 0
    match_count = 0

    for dep in deps:
        if dep.rom_rel_path.lower() in auto_isolated_apks:
            dep.status = MatchStatus.PROTECTED_TARGET
            dep.risk = RiskLevel.HIGH
            protected_count += 1
            if mode == ExtractionMode.EXHAUSTIVE_SAFE:
                dep.disposition = ExportDisposition.EXTRACT_REFERENCE_ONLY
                dep.included = False
                dep.decision_label = "Doublon isolé → reference_only"
                dep.decision_reason = auto_isolated_apks[dep.rom_rel_path.lower()]
            else:
                dep.disposition = ExportDisposition.INCLUDE_IN_MAGISK
                dep.included = True
                dep.decision_label = "Doublon forcé (mode intégral)"
                dep.decision_reason = auto_isolated_apks[dep.rom_rel_path.lower()]
            continue
        if dep.status == MatchStatus.MATCH:
            dep.disposition = ExportDisposition.ALREADY_MATCH
            dep.included = False
            dep.decision_label = "Déjà présent"
            dep.decision_reason = "SHA-256 identique sur la ROM cible — inutile de dupliquer."
            match_count += 1
            continue

        if dep.status == MatchStatus.EXTERNAL_REF:
            dep.disposition = ExportDisposition.ALREADY_MATCH
            dep.included = False
            dep.decision_label = "Référence externe"
            dep.decision_reason = "Fourni nativement par l'API système Android/cible."
            match_count += 1
            continue

        is_core = _is_target_protected_core(dep)
        if is_core and dep.target_path:
            dep.status = MatchStatus.PROTECTED_TARGET
            dep.risk = RiskLevel.HIGH
            protected_count += 1
            if mode == ExtractionMode.EXHAUSTIVE_SAFE:
                dep.disposition = ExportDisposition.EXTRACT_REFERENCE_ONLY
                dep.included = False
                dep.decision_label = "Protégé cible → reference_only"
                dep.decision_reason = "Composant système noyau divergent sur la cible. Extrait en reference_only/ pour éviter un bootloop."
            else:
                dep.disposition = ExportDisposition.INCLUDE_IN_MAGISK
                dep.included = True
                dep.decision_label = "Forcé (mode intégral)"
                dep.decision_reason = "Inclus explicitement en mode Exhaustif intégral — risque de bootloop à tester prudemment."
            continue

        # Divergent existing core vendor HAL/VINTF on non-matching platform -> protect in SAFE mode
        if (
            dep.target_path
            and dep.status == MatchStatus.MISMATCH
            and dep.kind in (DependencyKind.VINTF_MANIFEST, DependencyKind.HW_BINARY, DependencyKind.INIT_RC)
            and not same_plat
        ):
            dep.status = MatchStatus.PROTECTED_TARGET
            dep.risk = RiskLevel.HIGH
            protected_count += 1
            if mode == ExtractionMode.EXHAUSTIVE_SAFE:
                dep.disposition = ExportDisposition.EXTRACT_REFERENCE_ONLY
                dep.included = False
                dep.decision_label = "HAL/VINTF cible protégé → reference_only"
                dep.decision_reason = "SoC/plateforme différente : écraser ce HAL/VINTF peut casser la caméra ou bloquer le boot."
            else:
                dep.disposition = ExportDisposition.INCLUDE_IN_MAGISK
                dep.included = True
                dep.decision_label = "Forcé (mode intégral)"
                dep.decision_reason = "Inclus en mode Exhaustif intégral malgré divergence de plateforme."
            continue

        # Regular missing/mismatch/critical file -> include in Magisk + ROM tree
        dep.disposition = ExportDisposition.INCLUDE_IN_MAGISK
        dep.included = True
        if dep.status == MatchStatus.CRITICAL_CONFLICT:
            critical_count += 1
            dep.decision_label = "Inclus — à vérifier"
            dep.decision_reason = dep.note or "Dépendance critique manquante ou conflictuelle."
        elif dep.status == MatchStatus.MISSING:
            missing_count += 1
            dep.decision_label = "Inclus (manquant cible)"
            dep.decision_reason = dep.discovery_reason or "Absent sur la ROM cible, requis par MiuiCamera."
        else:
            mismatch_count += 1
            dep.decision_label = "Inclus (mise à jour source)"
            dep.decision_reason = dep.note or "Version source différente de la cible."

    # Compute factual BootloopVerdict & realistic readiness score
    reasons: List[str] = []
    actions: List[str] = []

    score = 92
    if not same_plat:
        score -= 22
        reasons.append(f"Plateformes différentes : source {source.platform or ssoc.value} vs cible {target.platform or tsoc.value}.")
        actions.append("Tester d'abord le module Magisk généré en mode sécurisé avant toute intégration directe dans la ROM.")
    else:
        reasons.append(f"Plateforme / SoC compatible : {source.platform or ssoc.value} ↔ {target.platform or tsoc.value}.")

    if toem != TargetOem.XIAOMI and soem == TargetOem.XIAOMI:
        score -= 10
        reasons.append(f"Cible non-MIUI ({toem.value}) : les APKs MIUI/framework extraites sont essentielles.")
        actions.append("Vérifier les signatures / privilèges et le fichier privapp-permissions synthétisé.")

    if collisions:
        score -= 12 * len(collisions)
        for c in collisions:
            reasons.append(c)
        actions.append("Désactiver l'APK en doublon portant le même packageName avant le flash Magisk.")

    if critical_count > 0:
        score -= min(30, critical_count * 4)
        reasons.append(f"{critical_count} conflit(s) critique(s) (DT_NEEDED introuvable ou ressource majeure manquante).")
        actions.append("Inspecter l'onglet Libs ELF & symlinks pour fournir les .so manquants restants.")

    if protected_count > 0:
        reasons.append(f"{protected_count} fichier(s) noyau cible protégé(s) et copiés séparément dans reference_only/.")
        actions.append("Comparer manuellement reference_only/ avant toute intégration système définitive dans MIO Kitchen.")

    if mode == ExtractionMode.EXHAUSTIVE_FULL and protected_count > 0:
        score -= 20
        reasons.append("Mode Exhaustif intégral actif : certains fichiers système protégés sont inclus dans le module Magisk.")

    if not target.has_file_contexts:
        score -= 5
        reasons.append("file_contexts cible absent : utilisation des contextes SELinux canoniques Android.")
        actions.append("Ouvrir la racine complète du projet MIO Kitchen (incluant le dossier config/) pour des labels exacts.")

    if not actions:
        actions.append("Le module Magisk sécurisé et l'arborescence MIO Kitchen sont prêts à être exportés.")

    score = max(10, min(100, score))

    if mode == ExtractionMode.EXHAUSTIVE_FULL and protected_count > 0:
        verdict = BootloopVerdict.RISKY
    elif critical_count >= 5 or len(collisions) >= 2:
        verdict = BootloopVerdict.RISKY
    elif not same_plat or collisions or critical_count > 0 or protected_count > 0:
        verdict = BootloopVerdict.CAUTION
    else:
        verdict = BootloopVerdict.SAFE

    all_warnings = list(warnings) + collisions

    return PortingReport(
        source_root=source.root_path,
        target_root=target.root_path,
        extraction_mode=mode,
        source_summary=source.summary_label,
        target_summary=target.summary_label,
        platform_comparison=(
            f"Même plateforme ({source.platform or ssoc.value})"
            if same_plat
            else f"Cross-plateforme ({source.platform or ssoc.value} → {target.platform or tsoc.value})"
        ),
        detected_soc=ssoc.value if ssoc != SocFamily.UNKNOWN else tsoc.value,
        detected_oem=toem.value,
        same_platform=same_plat,
        readiness_score=score,
        bootloop_verdict=verdict,
        verdict_reasons=reasons,
        decision_actions=actions,
        warnings=all_warnings,
        filtered_noise_count=noise_count,
        transitive_passes=transitive_passes,
        apk_profiles=apk_profiles,
        dependencies=deps,
    )
