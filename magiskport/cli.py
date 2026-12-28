from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __app_name__, __version__
from .analyzer.porting_analyzer import PortingAnalyzer
from .exporter.bundle_exporter import export_all
from .mio_kitchen import probe_mio_kitchen_project
from .models import ExtractionMode, ModuleConfig


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="magiskport",
        description=f"{__app_name__} v{__version__} — Extraction exhaustive MiuiCamera pour MIO Kitchen (Ubuntu 25, 100% offline)",
    )
    sub = parser.add_subparsers(dest="command")

    p_probe = sub.add_parser("probe", help="Inspecter rapidement un dossier MIO Kitchen")
    p_probe.add_argument("path", help="Chemin du dossier MIO Kitchen décompressé")

    p_run = sub.add_parser("analyze", help="Analyser deux dossiers MIO Kitchen (source vs cible) et exporter")
    p_run.add_argument("--source", required=True, help="Dossier MIO Kitchen source (contenant MiuiCamera)")
    p_run.add_argument("--target", required=True, help="Dossier MIO Kitchen cible")
    p_run.add_argument("--output", default=os.path.expanduser("~/MagiskPort_Exports"), help="Dossier de sortie")
    p_run.add_argument(
        "--mode",
        choices=("safe", "full"),
        default="safe",
        help="Mode d'extraction : 'safe' (recommandé anti-bootloop) ou 'full' (intégral)",
    )
    p_run.add_argument("--apk", action="append", default=[], help="APK caméra spécifique (répétable)")
    p_run.add_argument("--module-id", default="miui_camera_port", help="ID du module Magisk")
    p_run.add_argument("--module-name", default="MiuiCamera Port", help="Nom du module Magisk")
    p_run.add_argument("--version", default="v1.0", help="Version du module")
    p_run.add_argument("--export", action="store_true", help="Générer immédiatement le triple export (ZIP + ROM + rapports)")
    p_run.add_argument("--no-zip", action="store_true", help="Désactiver l'export du ZIP Magisk")
    p_run.add_argument("--no-rom-tree", action="store_true", help="Désactiver l'export rom_integration/")
    p_run.add_argument("--resetprop", action="store_true", help="Inclure post-fs-data.sh avec resetprop")
    return parser


def _cmd_probe(path: str) -> int:
    proj = probe_mio_kitchen_project(path)
    print(f"Dossier      : {proj.root_path}")
    print(f"Valide       : {'oui' if proj.is_valid else 'non'}")
    print(f"Résumé       : {proj.summary_label}")
    print(f"SAR          : {'oui' if proj.is_sar else 'non'}")
    print(f"Partitions   : {', '.join(proj.partitions.keys()) or 'aucune'}")
    print(f"fs_config    : {'détecté' if proj.has_fs_config else 'absent'} ({len(proj.fs_configs)} entrée(s))")
    print(f"file_contexts: {'détecté' if proj.has_file_contexts else 'absent'} ({len(proj.file_contexts)} règle(s))")
    print(f"APKs caméra  : {len(proj.detected_camera_apks)}")
    for apk in proj.detected_camera_apks:
        print(f"  - {apk}")
    for w in proj.warnings:
        print(f"[!] {w}")
    return 0 if proj.is_valid else 2


def _cmd_analyze(args: argparse.Namespace) -> int:
    src = probe_mio_kitchen_project(args.source)
    tgt = probe_mio_kitchen_project(args.target)
    if not src.is_valid:
        print(f"Erreur source invalide : {', '.join(src.warnings)}", file=sys.stderr)
        return 2
    if not tgt.is_valid:
        print(f"Erreur cible invalide : {', '.join(tgt.warnings)}", file=sys.stderr)
        return 2

    mode = ExtractionMode.EXHAUSTIVE_FULL if args.mode == "full" else ExtractionMode.EXHAUSTIVE_SAFE
    cfg = ModuleConfig(
        module_id=args.module_id,
        module_name=args.module_name,
        version=args.version,
        output_dir=args.output,
        extraction_mode=mode,
        include_post_fs_resetprop=args.resetprop,
        export_magisk_zip=not args.no_zip,
        export_rom_tree=not args.no_rom_tree,
        export_reference_only=True,
        export_reports=True,
    )

    analyzer = PortingAnalyzer()
    report = analyzer.analyze(
        source=src,
        target=tgt,
        config=cfg,
        selected_camera_apks=args.apk or None,
        progress_cb=lambda pct, msg: print(f"[{pct:3d}%] {msg}"),
    )
    c = report.counts()
    print("")
    print(f"Verdict : {report.bootloop_verdict.label}")
    print(f"Score   : {report.readiness_score}/100")
    print(
        f"Bilan   : {c['total']} total | {c['included_magisk']} inclus | {c['reference_only']} reference_only | "
        f"{c['critical']} critique(s) | {c['apks_total']} APK/JAR | {c['filtered_noise']} bruit filtré"
    )

    if args.export:
        Path(args.output).mkdir(parents=True, exist_ok=True)
        export_all(report, cfg, progress_cb=lambda pct, msg: print(f"[EXP {pct:3d}%] {msg}"))
        if report.exported_zip_path:
            print(f"Module Magisk : {report.exported_zip_path}")
        if report.exported_rom_tree_dir:
            print(f"ROM MIO Tree  : {report.exported_rom_tree_dir}")
        if report.exported_report_html:
            print(f"Rapport HTML  : {report.exported_report_html}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "probe":
        return _cmd_probe(args.path)
    if args.command == "analyze":
        return _cmd_analyze(args)
    parser.print_help()
    return 0
