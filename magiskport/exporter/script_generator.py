from __future__ import annotations

from typing import List, Optional, Sequence
from xml.sax.saxutils import escape

from ..models import (
    DependencyKind,
    DependencyRecord,
    ExportDisposition,
    ModuleConfig,
    PortingReport,
    RomProject,
)

_DATA_BAD_CONTEXTS = ("system_data_file", "app_data_file", "unlabeled", "data_file")


def generate_privapp_permissions_xml(package_name: str, permissions: Sequence[str]) -> str:
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<permissions>",
        f'    <privapp-permissions package="{escape(package_name)}">',
    ]
    for p in sorted(set(permissions)):
        lines.append(f'        <permission name="{escape(p)}"/>')
    lines.extend([
        "    </privapp-permissions>",
        "</permissions>",
        "",
    ])
    return "\n".join(lines)


def generate_module_prop(config: ModuleConfig) -> str:
    return "\n".join([
        f"id={config.module_id}",
        f"name={config.module_name}",
        f"version={config.version}",
        f"versionCode={config.version_code}",
        f"author={config.author}",
        f"description={config.description}",
        "",
    ])


def generate_system_prop(report: PortingReport) -> str:
    lines = [
        "# Propriétés générées par MagiskPort Studio (fusion sécurisée multi-lens)",
    ]
    seen = set()
    for d in report.dependencies:
        if d.kind == DependencyKind.SYSTEM_PROP and d.included and "=" in d.name:
            if d.name not in seen:
                seen.add(d.name)
                lines.append(d.name)
    return "\n".join(lines) + "\n"


def generate_sepolicy_rules(report: PortingReport) -> str:
    lines = [
        "# Règles SELinux minimales pour MiuiCamera (sans mode permissive global)",
        "# Contextes réels issus de MIO Kitchen ou canoniques Android",
        "allow priv_app vendor_camera_prop file { read open getattr map }",
        "allow system_app vendor_camera_prop file { read open getattr map }",
        "allow platform_app vendor_camera_prop file { read open getattr map }",
        "allow cameraserver vendor_file file { read open getattr map execute }",
        "allow hal_camera_default vendor_adsprpcd_file file { read open getattr map }",
        "allow hal_camera_default vendor_configs_file file { read open getattr map }",
    ]
    has_campost = any("campostproc" in d.name.lower() or "mialgo" in d.name.lower() for d in report.dependencies)
    if has_campost:
        lines.extend([
            "allow priv_app hal_camera_default binder { call transfer }",
            "allow hal_camera_default priv_app binder { call transfer }",
        ])
    return "\n".join(lines) + "\n"


def generate_customize_sh(report: PortingReport, config: ModuleConfig) -> str:
    lines = [
        "#!/system/bin/sh",
        "SKIPUNZIP=1",
        "",
        f'ui_print "*********************************************"',
        f'ui_print "  {config.module_name} ({config.version})"',
        f'ui_print "  Généré par MagiskPort Studio (100% offline)"',
        f'ui_print "  Verdict : {report.bootloop_verdict.label}"',
        f'ui_print "*********************************************"',
        "",
        'ui_print "- Extraction des fichiers du module..."',
        'unzip -o "$ZIPFILE" -x "META-INF/*" -d "$MODPATH" >&2',
        "",
    ]

    if report.replace_paths:
        lines.append("REPLACE=\"")
        for rp in sorted(set(report.replace_paths)):
            lines.append(rp)
        lines.append("\"")
        lines.append("")

    lines.extend([
        "ui_print \"- Application des permissions et contextes SELinux vérifiés...\"",
        "set_perm_recursive \"$MODPATH\" 0 0 0755 0644",
    ])

    seen_perm = set()
    for d in report.dependencies:
        if not d.included or d.disposition == ExportDisposition.ALREADY_MATCH:
            continue
        if not d.magisk_rel_path or d.kind == DependencyKind.SYSTEM_PROP:
            continue
        mp = f'"$MODPATH/{d.magisk_rel_path}"'
        uid = d.uid if d.uid.isdigit() else "0"
        gid = d.gid if d.gid.isdigit() else "0"
        mode = d.file_mode if d.file_mode else "0644"
        ctx = d.se_context.strip()
        if any(bad in ctx for bad in _DATA_BAD_CONTEXTS):
            ctx = "u:object_r:system_file:s0"
        cmd = f"set_perm {mp} {uid} {gid} {mode} {ctx}" if ctx else f"set_perm {mp} {uid} {gid} {mode}"
        if cmd not in seen_perm:
            seen_perm.add(cmd)
            lines.append(cmd)

    lines.extend([
        "",
        'ui_print "- Installation terminée. Redémarrez pour activer le portage."',
        "",
    ])
    return "\n".join(lines)


def generate_mio_fs_config_patch(report: PortingReport) -> str:
    lines = [
        "# Patch fs_config pour intégration MIO Kitchen",
        "# Format : <chemin_partition> <uid> <gid> <mode> [capabilities]",
    ]
    seen = set()
    for d in report.dependencies:
        if d.disposition != ExportDisposition.INCLUDE_IN_MAGISK or not d.included:
            continue
        if not d.rom_rel_path or d.rom_rel_path.startswith("__props__/"):
            continue
        line = f"{d.rom_rel_path} {d.uid} {d.gid} {d.file_mode}"
        if d.capabilities:
            line += f" {d.capabilities}"
        if line not in seen:
            seen.add(line)
            lines.append(line)
    return "\n".join(lines) + "\n"


def generate_mio_file_contexts_patch(report: PortingReport) -> str:
    lines = [
        "# Patch file_contexts pour intégration MIO Kitchen",
        "# Contextes SELinux vérifiés (labels système/vendor uniquement).",
    ]
    seen = set()
    for d in report.dependencies:
        if d.disposition != ExportDisposition.INCLUDE_IN_MAGISK or not d.included:
            continue
        if not d.rom_rel_path or d.rom_rel_path.startswith("__props__/"):
            continue
        ctx = d.se_context.strip()
        if any(bad in ctx for bad in _DATA_BAD_CONTEXTS):
            ctx = "u:object_r:system_file:s0"
        esc_path = "/" + d.rom_rel_path.replace(".", r"\.")
        line = f"{esc_path} {ctx}"
        if line not in seen:
            seen.add(line)
            lines.append(line)
    return "\n".join(lines) + "\n"


def generate_build_prop_patch(report: PortingReport) -> str:
    lines = [
        "# Patch build.prop pour intégration MIO Kitchen",
        "# Fusionner dans system/build.prop ou vendor/build.prop selon le préfixe.",
    ]
    for d in report.dependencies:
        if d.kind == DependencyKind.SYSTEM_PROP and d.included and "=" in d.name:
            lines.append(f"{d.name}  # {d.note}" if d.note else d.name)
    return "\n".join(lines) + "\n"


def generate_sepolicy_notes_te(report: PortingReport) -> str:
    lines = [
        "# Notes SELinux (.te) pour intégration système directe (sepolicy / vendor_sepolicy.cil)",
        "# À adapter uniquement si des denials avc apparaissent dans dmesg / logcat.",
        "",
    ]
    lines.append(generate_sepolicy_rules(report).strip())
    return "\n".join(lines) + "\n"


def generate_post_fs_data_sh(report: PortingReport) -> str:
    lines = [
        "#!/system/bin/sh",
        "# Resetprop optionnel au boot (post-fs-data)",
    ]
    for d in report.dependencies:
        if d.kind == DependencyKind.SYSTEM_PROP and d.included and "=" in d.name:
            k, v = d.name.split("=", 1)
            lines.append(f'resetprop -n "{k}" "{v}"')
    return "\n".join(lines) + "\n"


def populate_report_scripts(report: PortingReport, config: ModuleConfig, target: Optional[RomProject] = None) -> None:
    report.module_prop = generate_module_prop(config)
    report.system_prop = generate_system_prop(report)
    report.sepolicy_rule = generate_sepolicy_rules(report)
    report.customize_sh = generate_customize_sh(report, config)
    report.fs_config_patch = generate_mio_fs_config_patch(report)
    report.file_contexts_patch = generate_mio_file_contexts_patch(report)
    report.build_prop_patch = generate_build_prop_patch(report)
    report.sepolicy_notes_te = generate_sepolicy_notes_te(report)
