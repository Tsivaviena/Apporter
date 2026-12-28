from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Dict, List, Sequence

from ..models import CameraFeatureDiagnostic, DependencyRecord, MatchStatus


@dataclass
class DeviceFeatureFlag:
    name: str
    value: str
    tag_type: str = "bool"


_CAMERA_FLAG_TOKENS = (
    "camera",
    "lens",
    "tele",
    "ultra",
    "wide",
    "macro",
    "bokeh",
    "portrait",
    "night",
    "hdr",
    "eis",
    "ois",
    "sat",
    "raw",
    "pro",
    "8k",
    "4k",
    "slow",
    "heif",
    "vlog",
    "clone",
    "mimoji",
    "watermark",
    "leica",
    "parallel",
    "mialgo",
    "front",
    "rear",
    "aux",
)


def parse_camera_flags(xml_text: str) -> List[DeviceFeatureFlag]:
    flags: List[DeviceFeatureFlag] = []
    if not xml_text.strip():
        return flags
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return flags

    for elem in root.iter():
        tag = elem.tag.split("}")[-1].lower()
        name = elem.attrib.get("name", "").strip()
        if not name:
            continue
        if not any(tok in name.lower() for tok in _CAMERA_FLAG_TOKENS):
            continue
        val = (elem.text or "").strip()
        if tag in ("bool", "integer", "string", "float"):
            flags.append(DeviceFeatureFlag(name=name, value=val, tag_type=tag))
    return flags


def build_feature_diagnostics(
    deps: Sequence[DependencyRecord],
    flags: Sequence[str],
    build_props: Dict[str, str],
) -> List[CameraFeatureDiagnostic]:
    """Evaluate 14 camera lens & processing categories strictly from detected files/flags/props."""
    specs = [
        ("Capteur principal & HDR", "Optique", ("sensor", "camx", "chi_", "imx", "s5k", "ov", "hdr", "tuning", "chromatix")),
        ("Ultra grand-angle (UW)", "Optique", ("ultra", "uw", "wide", "aux", "0.6", "macro_wide", "lens")),
        ("Téléobjectif / Zoom hybride", "Optique", ("tele", "sat", "zoom", "periscope", "o1_", "o2_", "t1_")),
        ("Mode Macro", "Optique", ("macro", "supermacro", "close")),
        ("Caméra frontale / Selfie", "Optique", ("front", "selfie", "beauty", "face", "skin")),
        ("Portrait & Bokeh", "Calculatoire", ("bokeh", "portrait", "depth", "arcsoft_portrait", "blur", "midepth")),
        ("Mode Nuit (Super Night)", "Calculatoire", ("night", "supernight", "llhdr", "mfnr", "sn_", "lowlight")),
        ("Traitement parallèle (IS / Mialgo)", "Pipeline", ("mialgo", "parallel", "postproc", "ambt", "campostproc", "bgservice")),
        ("Stabilisation vidéo (EIS / OIS)", "Vidéo", ("eis", "ois", "vidhance", "gyro", "steady", "stabiliz")),
        ("Vidéo 4K / 8K / Ralenti & Codecs", "Vidéo", ("media_codecs", "media_profiles", "codec", "hevc", "c2", "omx", "slow", "hfr", "8k", "4k")),
        ("Mode Pro / RAW / LOG", "Avancé", ("raw", "dng", "pro", "manual", "heif", "10bit")),
        ("DSP / Hexagon / AI", "Matériel", ("rfsa", "adsp", "cdsp", "hexagon", "dsp", "snpe", "qnn", "npu", "apu")),
        ("Écosystème MIUI & Ressources", "Framework", ("miui.apk", "miuicamera-res", "miui-framework", "framework-ext-res", "miuisystem", "zxing", "cloud-common")),
        ("Accès Multi-Lens (Aux / Privapp)", "Système", ("privapp-permissions", "aux.packagelist", "privapp.list", "public.libraries")),
    ]

    low_paths = [(d.name.lower() + " " + d.rom_rel_path.lower() + " " + d.note.lower(), d) for d in deps]
    low_flags = [f.lower() for f in flags]
    aux_prop = build_props.get("vendor.camera.aux.packagelist", "") + " " + build_props.get("persist.vendor.camera.privapp.list", "")

    results: List[CameraFeatureDiagnostic] = []
    for title, category, tokens in specs:
        matched_deps = [d for txt, d in low_paths if any(tok in txt for tok in tokens)]
        matched_flags = [f for f in low_flags if any(tok in f for tok in tokens)]
        prop_hit = (title.startswith("Accès Multi-Lens") and "com.android.camera" in aux_prop.lower())
        total = len(matched_deps) + len(matched_flags) + (1 if prop_hit else 0)

        if total == 0:
            status = MatchStatus.MISSING
            detail = "Aucune brique détectée sur la source pour cette catégorie."
        else:
            crit = sum(1 for d in matched_deps if d.status == MatchStatus.CRITICAL_CONFLICT)
            miss = sum(1 for d in matched_deps if d.status == MatchStatus.MISSING)
            prot = sum(1 for d in matched_deps if d.status == MatchStatus.PROTECTED_TARGET)
            if crit > 0:
                status = MatchStatus.CRITICAL_CONFLICT
                detail = f"{total} élément(s) détecté(s) dont {crit} conflit(s) critique(s) à vérifier."
            elif prot > 0:
                status = MatchStatus.PROTECTED_TARGET
                detail = f"{total} élément(s) détecté(s), {prot} protégé(s) côté cible (copiés en reference_only)."
            elif miss > 0:
                status = MatchStatus.MISSING
                detail = f"{total} élément(s) détecté(s) dont {miss} manquant(s) sur la cible (à ajouter)."
            else:
                status = MatchStatus.MATCH
                detail = f"{total} élément(s) présent(s) / couvert(s) ({len(matched_flags)} flag(s) XML)."

        results.append(
            CameraFeatureDiagnostic(
                name=title,
                category=category,
                status=status,
                detail=detail,
                matched_count=total,
            )
        )
    return results
