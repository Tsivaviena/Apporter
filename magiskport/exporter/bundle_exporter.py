from __future__ import annotations

import hashlib
import os
import shutil
import threading
import zipfile
from pathlib import Path
from typing import Callable, Optional
from xml.sax.saxutils import escape

from ..models import DependencyKind, ExportDisposition, ModuleConfig, PortingReport
from .report_generator import (
    generate_interactive_html_report,
    generate_json_report,
    generate_txt_report,
)
from .script_generator import generate_post_fs_data_sh, populate_report_scripts

ProgressCb = Optional[Callable[[int, str], None]]
LogCb = Optional[Callable[[str], None]]

_UPDATE_BINARY_SH = """#!/sbin/sh
#################
# Initialization
#################
umask 022
ui_print() { echo "$1"; }
require_new_magisk() {
  ui_print "*******************************"
  ui_print " Please install Magisk v20.4+! "
  ui_print "*******************************"
  exit 1
}
OUTFD=$2
ZIPFILE=$3
mount /data 2>/dev/null
[ -f /data/adb/magisk/util_functions.sh ] || require_new_magisk
. /data/adb/magisk/util_functions.sh
[ $MAGISK_VER_CODE -lt 20400 ] && require_new_magisk
install_module
exit 0
"""

_UPDATER_SCRIPT = "#MAGISK\n"


def _sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_copy_payload(src_path: str, dst: Path, virtual_content: Optional[str]) -> bool:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if virtual_content is not None:
        dst.write_text(virtual_content, encoding="utf-8")
        return True
    if src_path and os.path.isfile(src_path):
        shutil.copy2(src_path, dst)
        return True
    return False


def _integration_guide_md(report: PortingReport, config: ModuleConfig) -> str:
    return f"""# Guide d'intégration MIO Kitchen — {config.module_name}

- **Verdict anti-bootloop** : {report.bootloop_verdict.label}
- **Score de préparation** : {report.readiness_score}/100
- **Source** : `{report.source_root}`
- **Cible** : `{report.target_root}`

## Contenu de ce dossier

1. `system/`, `vendor/`, `product/`, `system_ext/`, `odm/`, `mi_ext/` :
   Fichiers prêts à être fusionnés dans votre projet MIO Kitchen cible.
2. `reference_only/` :
   Composants noyau/HAL/JAR **protégés côté cible** (extraits ici pour étude sans risque de bootloop).
   Ne les copiez dans la ROM cible qu'après comparaison manuelle.
3. `fs_config.patch` :
   Lignes exactes UID/GID/mode à ajouter dans `config/<partition>_fs_config`.
4. `file_contexts.patch` :
   Contextes SELinux exacts (zéro label `/data`) à ajouter dans `config/<partition>_file_contexts`.
5. `build.prop.patch` :
   Propriétés caméra / multi-lens fusionnées à intégrer dans `build.prop`.
6. `sepolicy_notes.te` :
   Règles SELinux minimales à adapter si des denials AVC surviennent.
7. `device_features_diff.xml` :
   Flags caméra / multi-lens détectés sur la source à reporter si manquants côté cible.
8. `apply_rom_integration.sh` :
   Script d'intégration automatique sûr (simulation `--dry-run` par défaut, sauvegarde automatique avec `--apply`).

## Procédure recommandée

1. Testez d'abord le module **Magisk `.zip`** généré dans le même dossier de sortie.
2. Une fois la caméra et toutes les focales validées sous Magisk, simulez l'intégration :
   `./apply_rom_integration.sh /chemin/vers/target_rom --dry-run`
3. Appliquez réellement avec sauvegarde automatique :
   `./apply_rom_integration.sh /chemin/vers/target_rom --apply`
"""


def export_all(
    report: PortingReport,
    config: ModuleConfig,
    progress_cb: ProgressCb = None,
    log_cb: LogCb = None,
    cancel_event: Optional[threading.Event] = None,
) -> PortingReport:
    """Generate triple output: (1) Magisk ZIP, (2) MIO Kitchen ROM tree + reference_only, (3) TXT/JSON/HTML reports."""
    def prog(pct: int, msg: str) -> None:
        if progress_cb:
            progress_cb(pct, msg)
        if log_cb:
            log_cb(msg)

    def check_cancel() -> None:
        if cancel_event and cancel_event.is_set():
            raise RuntimeError("Export annulé par l'utilisateur.")

    out_root = Path(config.output_dir or os.path.expanduser("~/MagiskPort_Exports")).expanduser()
    out_root.mkdir(parents=True, exist_ok=True)

    # Refresh scripts right before export in case user toggled checkboxes
    populate_report_scripts(report, config)

    safe_id = "".join(ch if (ch.isalnum() or ch in "_-") else "_" for ch in config.module_id).strip("_") or "miui_camera_port"

    # 1. Generate TXT / JSON / HTML reports first so TXT can also be bundled inside Magisk ZIP
    txt_report = generate_txt_report(report)
    if config.export_reports:
        prog(15, "Génération des rapports TXT, JSON et HTML interactif…")
        txt_path = out_root / f"rapport_analyse_{safe_id}.txt"
        json_path = out_root / f"rapport_analyse_{safe_id}.json"
        html_path = out_root / f"rapport_analyse_{safe_id}.html"
        txt_path.write_text(txt_report, encoding="utf-8")
        json_path.write_text(generate_json_report(report), encoding="utf-8")
        html_path.write_text(generate_interactive_html_report(report), encoding="utf-8")
        report.exported_report_txt = str(txt_path)
        report.exported_report_json = str(json_path)
        report.exported_report_html = str(html_path)
    check_cancel()

    # 2. Flashable Magisk ZIP
    if config.export_magisk_zip:
        prog(40, "Création du module Magisk flashable (.zip)…")
        zip_path = out_root / f"{safe_id}_{config.version}.zip"
        added_entries = set()
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            def put_text(arc: str, content: str) -> None:
                if arc not in added_entries:
                    added_entries.add(arc)
                    zf.writestr(arc, content.encode("utf-8"))

            put_text("META-INF/com/google/android/update-binary", _UPDATE_BINARY_SH)
            put_text("META-INF/com/google/android/updater-script", _UPDATER_SCRIPT)
            put_text("module.prop", report.module_prop)
            put_text("customize.sh", report.customize_sh)
            put_text("system.prop", report.system_prop)
            put_text("sepolicy.rule", report.sepolicy_rule)
            if config.include_post_fs_resetprop:
                put_text("post-fs-data.sh", generate_post_fs_data_sh(report))
            put_text("rapport_analyse_complet.txt", txt_report)

            inc_deps = [
                d for d in report.dependencies
                if d.included
                and d.disposition != ExportDisposition.ALREADY_MATCH
                and d.kind != DependencyKind.SYSTEM_PROP
                and d.magisk_rel_path
            ]
            total = max(1, len(inc_deps))
            for idx, d in enumerate(inc_deps):
                check_cancel()
                arc = d.magisk_rel_path.replace("\\", "/").lstrip("/")
                if arc in added_entries:
                    continue
                if d.virtual_content is not None:
                    added_entries.add(arc)
                    zf.writestr(arc, d.virtual_content.encode("utf-8"))
                elif d.source_path and os.path.isfile(d.source_path):
                    added_entries.add(arc)
                    zf.write(d.source_path, arcname=arc)
                if idx % 25 == 0:
                    prog(40 + int(30 * idx / total), f"ZIP Magisk : {idx + 1}/{total} fichier(s)…")

        report.exported_zip_path = str(zip_path)
        report.exported_zip_size = zip_path.stat().st_size
        report.exported_zip_sha256 = _sha256_path(zip_path)
    check_cancel()

    # 3. MIO Kitchen ROM integration tree + reference_only/
    if config.export_rom_tree:
        prog(72, "Extraction de l'arborescence MIO Kitchen (rom_integration/ & reference_only/)…")
        rom_dir = out_root / "rom_integration"
        rom_dir.mkdir(parents=True, exist_ok=True)
        ref_dir = rom_dir / "reference_only"

        # Save patch files & safe automatic integration script
        (rom_dir / "fs_config.patch").write_text(report.fs_config_patch, encoding="utf-8")
        (rom_dir / "file_contexts.patch").write_text(report.file_contexts_patch, encoding="utf-8")
        (rom_dir / "build.prop.patch").write_text(report.build_prop_patch, encoding="utf-8")
        (rom_dir / "sepolicy_notes.te").write_text(report.sepolicy_notes_te, encoding="utf-8")
        (rom_dir / "INTEGRATION_MIO_KITCHEN.md").write_text(_integration_guide_md(report, config), encoding="utf-8")

        if report.device_feature_flags:
            df_lines = [
                '<?xml version="1.0" encoding="utf-8"?>',
                "<!-- Flags caméra/multi-lens détectés sur la source à vérifier dans config/device_features -->",
                "<features>",
            ]
            for item in sorted(set(report.device_feature_flags)):
                if "=" in item:
                    k, v = item.split("=", 1)
                    tag = "bool" if v.lower() in ("true", "false") else ("integer" if v.lstrip("-").isdigit() else "string")
                    df_lines.append(f'    <{tag} name="{escape(k)}">{escape(v)}</{tag}>')
            df_lines.append("</features>\n")
            (rom_dir / "device_features_diff.xml").write_text("\n".join(df_lines), encoding="utf-8")

        apply_script = rom_dir / "apply_rom_integration.sh"
        apply_script.write_text(
            """#!/usr/bin/env bash
set -euo pipefail

# Intégration automatique sécurisée dans un dossier MIO Kitchen cible.
# Par défaut : mode simulation (--dry-run). Ajoutez --apply pour copier avec sauvegarde.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_ROM="${1:-}"
MODE="${2:---dry-run}"

if [[ -z "$TARGET_ROM" || ! -d "$TARGET_ROM" ]]; then
  echo "Usage : $0 <dossier_mio_kitchen_cible> [--dry-run|--apply]"
  exit 2
fi

if [[ "$MODE" != "--apply" && "$MODE" != "--dry-run" ]]; then
  echo "Mode invalide : $MODE (utilisez --dry-run ou --apply)"
  exit 2
fi

PARTS=(system vendor product system_ext odm mi_ext)
BACKUP_DIR="$TARGET_ROM/backup_before_miuicamera_$(date +%Y%m%d_%H%M%S)"
echo "=== Intégration MagiskPort Studio ($MODE) ==="
echo "Cible : $TARGET_ROM"

for p in "${PARTS[@]}"; do
  [[ -d "$SCRIPT_DIR/$p" ]] || continue
  DST_BASE="$TARGET_ROM/$p"
  if [[ "$p" == "system" && -d "$TARGET_ROM/system/system" ]]; then
    DST_BASE="$TARGET_ROM/system/system"
  fi
  echo "- Partition $p -> $DST_BASE"
  if [[ "$MODE" == "--apply" ]]; then
    mkdir -p "$DST_BASE" "$BACKUP_DIR/$p"
    while IFS= read -r -d '' file; do
      rel="${file#"$SCRIPT_DIR/$p/"}"
      if [[ -e "$DST_BASE/$rel" ]]; then
        mkdir -p "$(dirname "$BACKUP_DIR/$p/$rel")"
        cp -a "$DST_BASE/$rel" "$BACKUP_DIR/$p/$rel"
      fi
      mkdir -p "$(dirname "$DST_BASE/$rel")"
      cp -a "$file" "$DST_BASE/$rel"
    done < <(find "$SCRIPT_DIR/$p" -type f -print0)
  else
    find "$SCRIPT_DIR/$p" -type f | sed "s|$SCRIPT_DIR/|  [SIMULATION] -> |"
  fi
done

if [[ -d "$TARGET_ROM/config" ]]; then
  for patch_spec in "fs_config.patch:fs_config" "file_contexts.patch:file_contexts"; do
    pfile="${patch_spec%%:*}"
    kind="${patch_spec##*:}"
    [[ -f "$SCRIPT_DIR/$pfile" ]] || continue
    while IFS= read -r line; do
      [[ -z "$line" || "$line" == "#"* ]] && continue
      key="${line%% *}"
      part_name=""
      for p in "${PARTS[@]}"; do
        if [[ "$key" == "$p/"* || "$key" == "/$p/"* ]]; then
          part_name="$p"
          break
        fi
      done
      [[ -n "$part_name" ]] || continue
      cfg_target="$TARGET_ROM/config/${part_name}_${kind}"
      [[ -f "$cfg_target" ]] || continue
      if ! grep -Fq "$key " "$cfg_target"; then
        if [[ "$MODE" == "--apply" ]]; then
          echo "$line" >> "$cfg_target"
        else
          echo "  [PATCH $part_name $kind] + $line"
        fi
      fi
    done < "$SCRIPT_DIR/$pfile"
  done
fi

if [[ "$MODE" == "--apply" ]]; then
  echo "Terminé ! Sauvegarde créée dans : $BACKUP_DIR"
else
  echo "Simulation terminée. Relancez avec --apply pour appliquer réellement."
fi
""",
            encoding="utf-8",
        )
        os.chmod(apply_script, 0o755)

        eligible = [
            d for d in report.dependencies
            if d.rom_rel_path
            and not d.rom_rel_path.startswith("__props__/")
            and d.kind != DependencyKind.SYSTEM_PROP
        ]
        total = max(1, len(eligible))
        for idx, d in enumerate(eligible):
            check_cancel()
            rel = d.rom_rel_path.replace("\\", "/").lstrip("/")
            if d.disposition == ExportDisposition.INCLUDE_IN_MAGISK and d.included:
                _safe_copy_payload(d.source_path, rom_dir / rel, d.virtual_content)
            elif config.export_reference_only and d.disposition == ExportDisposition.EXTRACT_REFERENCE_ONLY:
                _safe_copy_payload(d.source_path, ref_dir / rel, d.virtual_content)
            if idx % 30 == 0:
                prog(72 + int(25 * idx / total), f"Arborescence ROM : {idx + 1}/{total} fichier(s)…")

        report.exported_rom_tree_dir = str(rom_dir)

    prog(100, f"Exports terminés dans {out_root}")
    return report
