from __future__ import annotations

import html
import json
from dataclasses import asdict
from typing import Any, Dict

from ..models import ExportDisposition, MatchStatus, PortingReport


def _human_size(num: int) -> str:
    if num <= 0:
        return "0 o"
    units = ("o", "Ko", "Mo", "Go")
    val = float(num)
    for u in units:
        if val < 1024 or u == units[-1]:
            return f"{val:.1f} {u}" if u != "o" else f"{int(val)} o"
        val /= 1024.0
    return f"{num} o"


def generate_txt_report(report: PortingReport) -> str:
    c = report.counts()
    lines = [
        "==========================================================================",
        "  MAGISKPORT STUDIO — RAPPORT COMPLET D'ANALYSE & PORTAGE MIUI CAMERA",
        "==========================================================================",
        f"Date             : {report.created_at}",
        f"Mode             : {report.extraction_mode.label}",
        f"Source (MIO)     : {report.source_root}",
        f"  └─ Résumé      : {report.source_summary}",
        f"Cible (MIO)      : {report.target_root}",
        f"  └─ Résumé      : {report.target_summary}",
        f"Plateformes      : {report.platform_comparison}",
        f"SoC / OEM        : {report.detected_soc} / {report.detected_oem}",
        f"Passes BFS       : {report.transitive_passes}",
        f"Bruit filtré     : {report.filtered_noise_count}",
        "",
        "--- VERDICT ANTI-BOOTLOOP ------------------------------------------------",
        f"Verdict          : {report.bootloop_verdict.label}",
        f"Score préparation: {report.readiness_score}/100",
        "Justifications :",
    ]
    for r in report.verdict_reasons:
        lines.append(f"  • {r}")
    lines.append("Actions recommandées :")
    for a in report.decision_actions:
        lines.append(f"  → {a}")

    lines.extend([
        "",
        "--- SYNTHÈSE CHIFFRÉE ----------------------------------------------------",
        f"Total éléments   : {c['total']}",
        f"Inclus (Magisk)  : {c['included_magisk']}",
        f"reference_only/  : {c['reference_only']}",
        f"Critiques        : {c['critical']}",
        f"Manquants cible  : {c['missing']}",
        f"Divergents       : {c['mismatch']}",
        f"Identiques       : {c['match']}",
        f"APKs / JARs      : {c['apks_total']}",
    ])

    if report.warnings:
        lines.extend(["", "--- AVERTISSEMENTS -------------------------------------------------------"])
        for w in report.warnings:
            lines.append(f"  [!] {w}")

    lines.extend(["", "--- ÉCOSYSTÈME APKs MIUI, RESSOURCES & FRAMEWORK JARS --------------------"])
    for p in report.apk_profiles:
        col = f" [COLLISION: {p.collision_warning}]" if p.collision_warning else ""
        sym = f" | {len(p.symlinks_resolved)} symlink(s) résolu(s)" if p.symlinks_resolved else ""
        lines.append(
            f"  [{p.role_criticality}] {p.rel_path} — {p.package_name} ({p.role_label}){sym}{col}"
        )
        lines.append(f"      Rôle : {p.role_description}")
        if p.discovered_from:
            lines.append(f"      Découvert via : {', '.join(p.discovered_from[:5])}")

    lines.extend(["", "--- DIAGNOSTIC MULTI-LENS & MODES CAMÉRA ---------------------------------"])
    for fd in report.feature_diagnostics:
        lines.append(f"  [{fd.status.label:14s}] {fd.name} ({fd.category}) — {fd.detail}")

    lines.extend(["", "--- DÉTAIL DES DÉPENDANCES -----------------------------------------------"])
    for d in report.dependencies:
        sym = f" [SYMLINK -> {d.symlink_target}]" if d.is_symlink else ""
        lines.append(
            f"  [{d.status.label:14s}] [{d.disposition.label}] {d.rom_rel_path or d.name} "
            f"({d.kind.label}, {_human_size(d.source_size)}, {d.file_mode} {d.se_context}){sym}"
        )
        if d.required_by:
            lines.append(f"      Requis par : {', '.join(d.required_by[:5])}")
        if d.note:
            lines.append(f"      Note : {d.note}")
        if d.decision_reason:
            lines.append(f"      Décision : {d.decision_reason}")

    return "\n".join(lines) + "\n"


def _to_jsonable(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_jsonable(v) for v in obj]
    if hasattr(obj, "value"):
        return obj.value
    return obj


def generate_json_report(report: PortingReport) -> str:
    payload: Dict[str, Any] = _to_jsonable(asdict(report))
    payload["summary_counts"] = report.counts()
    return json.dumps(payload, indent=2, ensure_ascii=False)


def generate_interactive_html_report(report: PortingReport) -> str:
    """Self-contained dark-themed offline HTML report with searchable & filterable tabs."""
    c = report.counts()
    verdict_cls = {
        "SAFE": "ok",
        "CAUTION": "warn",
        "RISKY": "err",
    }.get(report.bootloop_verdict.value, "warn")

    apk_rows = []
    for p in report.apk_profiles:
        col_badge = f'<div class="warn-inline">⚠ {html.escape(p.collision_warning)}</div>' if p.collision_warning else ""
        sym_badge = f' <span class="pill info">{len(p.symlinks_resolved)} symlink(s)</span>' if p.symlinks_resolved else ""
        apk_rows.append(
            f"""<tr data-search="{html.escape((p.rel_path + ' ' + p.package_name + ' ' + p.role_label).lower())}">
                <td><span class="pill crit-{html.escape(p.role_criticality.lower())}">{html.escape(p.role_criticality)}</span></td>
                <td><strong>{html.escape(p.rel_path)}</strong>{sym_badge}<br><span class="muted">{html.escape(p.package_name)}</span>{col_badge}</td>
                <td><strong>{html.escape(p.role_label)}</strong><br><span class="muted">{html.escape(p.role_description)}</span></td>
                <td>{html.escape(', '.join(p.discovered_from[:4]) or '—')}</td>
                <td class="mono">{_human_size(p.size_bytes)}</td>
            </tr>"""
        )

    dep_rows = []
    for d in report.dependencies:
        st_cls = {
            MatchStatus.CRITICAL_CONFLICT: "err",
            MatchStatus.MISSING: "warn",
            MatchStatus.PROTECTED_TARGET: "prot",
            MatchStatus.MISMATCH: "info",
            MatchStatus.MATCH: "ok",
            MatchStatus.EXTERNAL_REF: "ok",
        }.get(d.status, "info")
        disp_cls = "ok" if d.disposition == ExportDisposition.INCLUDE_IN_MAGISK else ("prot" if d.disposition == ExportDisposition.EXTRACT_REFERENCE_ONLY else "muted-pill")
        search_txt = f"{d.name} {d.rom_rel_path} {d.layer.label} {d.kind.label} {d.status.label} {' '.join(d.required_by)} {d.se_context}".lower()
        sym_tag = ' <span class="pill info">symlink</span>' if d.is_symlink else ""
        virt_tag = ' <span class="pill prot">synthétisé</span>' if d.virtual_content is not None else ""
        dep_rows.append(
            f"""<tr data-layer="{html.escape(d.layer.value)}" data-status="{html.escape(d.status.value)}" data-search="{html.escape(search_txt)}">
                <td><span class="pill {st_cls}">{html.escape(d.status.label)}</span></td>
                <td><span class="pill {disp_cls}">{html.escape(d.disposition.label)}</span></td>
                <td class="mono"><strong>{html.escape(d.name)}</strong>{sym_tag}{virt_tag}<br><span class="muted">{html.escape(d.rom_rel_path or '—')}</span></td>
                <td>{html.escape(d.kind.label)}<br><span class="muted">{html.escape(d.layer.label)}</span></td>
                <td class="mono">{html.escape(d.file_mode)}<br><span class="muted">{html.escape(d.se_context)}</span></td>
                <td>{html.escape(', '.join(d.required_by[:3]) or '—')}</td>
            </tr>"""
        )

    feat_cards = []
    for fd in report.feature_diagnostics:
        f_cls = {
            MatchStatus.MATCH: "ok",
            MatchStatus.MISSING: "warn",
            MatchStatus.PROTECTED_TARGET: "prot",
            MatchStatus.CRITICAL_CONFLICT: "err",
        }.get(fd.status, "info")
        feat_cards.append(
            f"""<div class="card feat-card">
                <div class="feat-head"><span>{html.escape(fd.name)}</span><span class="pill {f_cls}">{html.escape(fd.status.label)}</span></div>
                <div class="muted">{html.escape(fd.category)} • {fd.matched_count} élément(s)</div>
                <p>{html.escape(fd.detail)}</p>
            </div>"""
        )

    reasons_html = "".join(f"<li>{html.escape(r)}</li>" for r in report.verdict_reasons)
    actions_html = "".join(f"<li>{html.escape(a)}</li>" for a in report.decision_actions)
    warnings_html = "".join(f"<li>⚠ {html.escape(w)}</li>" for w in report.warnings) or "<li class='muted'>Aucun avertissement.</li>"

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Rapport MagiskPort Studio — {html.escape(report.project_name)}</title>
<style>
  :root {{
    --bg: #0D1117; --surf: #161B22; --surf2: #1F2630; --border: #30363D;
    --text: #E6EDF3; --muted: #8B949E; --accent: #38BDF8;
    --ok: #22C55E; --warn: #F59E0B; --err: #EF4444; --prot: #818CF8;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }}
  header {{ padding: 20px 24px; background: var(--surf); border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px; }}
  header h1 {{ margin: 0; font-size: 20px; }}
  .sub {{ color: var(--muted); font-size: 13px; }}
  main {{ max-width: 1400px; margin: 0 auto; padding: 20px 24px 60px; }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }}
  .tab-btn {{ background: var(--surf); color: var(--text); border: 1px solid var(--border); padding: 9px 14px; border-radius: 8px; cursor: pointer; font-weight: 600; }}
  .tab-btn.active {{ background: var(--accent); color: #05131f; border-color: var(--accent); }}
  .panel {{ display: none; }}
  .panel.active {{ display: block; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 16px; }}
  .card {{ background: var(--surf); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi {{ font-size: 28px; font-weight: 700; margin-top: 4px; }}
  .verdict {{ border-left: 4px solid var(--warn); }}
  .verdict.ok {{ border-left-color: var(--ok); }}
  .verdict.err {{ border-left-color: var(--err); }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; border: 1px solid transparent; }}
  .pill.ok {{ background: rgba(34,197,94,.16); color: var(--ok); border-color: rgba(34,197,94,.35); }}
  .pill.warn {{ background: rgba(245,158,11,.16); color: var(--warn); border-color: rgba(245,158,11,.35); }}
  .pill.err {{ background: rgba(239,68,68,.16); color: var(--err); border-color: rgba(239,68,68,.35); }}
  .pill.prot {{ background: rgba(129,140,248,.16); color: var(--prot); border-color: rgba(129,140,248,.35); }}
  .pill.info {{ background: rgba(56,189,248,.16); color: var(--accent); border-color: rgba(56,189,248,.35); }}
  .pill.crit-critique {{ background: rgba(239,68,68,.16); color: var(--err); }}
  .pill.crit-requis {{ background: rgba(56,189,248,.16); color: var(--accent); }}
  .pill.crit-optionnel {{ background: rgba(139,148,158,.16); color: var(--muted); }}
  .pill.crit-protégé {{ background: rgba(129,140,248,.16); color: var(--prot); }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  .warn-inline {{ color: var(--warn); font-size: 12px; margin-top: 4px; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }}
  input, select {{ background: var(--surf); color: var(--text); border: 1px solid var(--border); padding: 8px 12px; border-radius: 8px; font-size: 13px; }}
  input {{ flex: 1; min-width: 240px; }}
  table {{ width: 100%; border-collapse: collapse; background: var(--surf); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: var(--surf2); color: var(--muted); font-weight: 600; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; word-break: break-all; }}
  pre {{ background: #090d12; border: 1px solid var(--border); padding: 14px; border-radius: 8px; overflow: auto; max-height: 420px; font-size: 12px; color: #c9d1d9; }}
  .feat-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }}
  .feat-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; font-weight: 600; margin-bottom: 4px; }}
  ul {{ margin: 6px 0 0 18px; padding: 0; }}
  .table-wrap {{ overflow-x: auto; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>MagiskPort Studio — Rapport d'analyse</h1>
    <div class="sub">{html.escape(report.source_summary)} → {html.escape(report.target_summary)} • {html.escape(report.created_at)}</div>
  </div>
  <div>
    <span class="pill {verdict_cls}">{html.escape(report.bootloop_verdict.label)}</span>
    <span class="pill info">Score {report.readiness_score}/100</span>
  </div>
</header>
<main>
  <div class="tabs">
    <button class="tab-btn active" onclick="showTab('verdict', this)">Verdict & Synthèse</button>
    <button class="tab-btn" onclick="showTab('apks', this)">APKs MIUI & Framework ({c['apks_total']})</button>
    <button class="tab-btn" onclick="showTab('deps', this)">Dépendances ({c['total']})</button>
    <button class="tab-btn" onclick="showTab('lens', this)">Diagnostic Multi-Lens ({len(report.feature_diagnostics)})</button>
    <button class="tab-btn" onclick="showTab('patches', this)">Scripts & Patchs MIO Kitchen</button>
  </div>

  <section id="tab-verdict" class="panel active">
    <div class="grid">
      <div class="card"><div class="muted">Score de préparation</div><div class="kpi">{report.readiness_score}/100</div></div>
      <div class="card"><div class="muted">Inclus (Magisk + ROM)</div><div class="kpi" style="color:var(--ok)">{c['included_magisk']}</div></div>
      <div class="card"><div class="muted">Protégés (reference_only)</div><div class="kpi" style="color:var(--prot)">{c['reference_only']}</div></div>
      <div class="card"><div class="muted">Conflits critiques</div><div class="kpi" style="color:var(--err)">{c['critical']}</div></div>
      <div class="card"><div class="muted">APKs / JARs extraits</div><div class="kpi" style="color:var(--accent)">{c['apks_total']}</div></div>
      <div class="card"><div class="muted">Bruit filtré (OEM/SoC/DEX)</div><div class="kpi">{c['filtered_noise']}</div></div>
    </div>
    <div class="card verdict {verdict_cls}" style="margin-bottom:14px">
      <h3>{html.escape(report.bootloop_verdict.label)}</h3>
      <p class="muted">{html.escape(report.platform_comparison)} • Mode : {html.escape(report.extraction_mode.label)} • {report.transitive_passes} passe(s) BFS</p>
      <strong>Justifications factuelles :</strong>
      <ul>{reasons_html}</ul>
      <br>
      <strong>Actions recommandées :</strong>
      <ul>{actions_html}</ul>
    </div>
    <div class="card">
      <h3>Avertissements & collisions</h3>
      <ul>{warnings_html}</ul>
    </div>
  </section>

  <section id="tab-apks" class="panel">
    <div class="toolbar">
      <input type="text" placeholder="Rechercher un APK, packageName ou rôle..." oninput="filterRows('apk-table', this.value)">
    </div>
    <div class="table-wrap">
      <table id="apk-table">
        <thead><tr><th>Criticité</th><th>Chemin / Package</th><th>Rôle fonctionnel</th><th>Découvert via</th><th>Taille</th></tr></thead>
        <tbody>{''.join(apk_rows)}</tbody>
      </table>
    </div>
  </section>

  <section id="tab-deps" class="panel">
    <div class="toolbar">
      <input id="dep-search" type="text" placeholder="Rechercher .so, HAL, XML, contexte SELinux..." oninput="filterDeps()">
      <select id="dep-layer" onchange="filterDeps()">
        <option value="">Toutes les couches</option>
        <option value="APK_FRAMEWORK">APKs MIUI & Framework</option>
        <option value="ELF_LIB">Libs ELF & symlinks</option>
        <option value="VINTF_HAL">HAL / VINTF & init.rc</option>
        <option value="CONFIG_XML">XML, permissions & props</option>
        <option value="SELINUX">SELinux & fs_config</option>
      </select>
      <select id="dep-status" onchange="filterDeps()">
        <option value="">Tous les statuts</option>
        <option value="CRITICAL_CONFLICT">Critique</option>
        <option value="MISSING">Manquant</option>
        <option value="PROTECTED_TARGET">Protégé cible</option>
        <option value="MISMATCH">Divergent</option>
        <option value="MATCH">Identique</option>
      </select>
    </div>
    <div class="table-wrap">
      <table id="dep-table">
        <thead><tr><th>Statut</th><th>Destination</th><th>Élément</th><th>Type</th><th>Mode / SELinux</th><th>Requis par</th></tr></thead>
        <tbody>{''.join(dep_rows)}</tbody>
      </table>
    </div>
  </section>

  <section id="tab-lens" class="panel">
    <div class="feat-grid">{''.join(feat_cards)}</div>
  </section>

  <section id="tab-patches" class="panel">
    <div class="card" style="margin-bottom:12px"><h3>customize.sh (Magisk)</h3><pre>{html.escape(report.customize_sh)}</pre></div>
    <div class="card" style="margin-bottom:12px"><h3>sepolicy.rule</h3><pre>{html.escape(report.sepolicy_rule)}</pre></div>
    <div class="card" style="margin-bottom:12px"><h3>system.prop</h3><pre>{html.escape(report.system_prop)}</pre></div>
    <div class="card" style="margin-bottom:12px"><h3>fs_config.patch (MIO Kitchen)</h3><pre>{html.escape(report.fs_config_patch)}</pre></div>
    <div class="card" style="margin-bottom:12px"><h3>file_contexts.patch (MIO Kitchen)</h3><pre>{html.escape(report.file_contexts_patch)}</pre></div>
    <div class="card"><h3>build.prop.patch (MIO Kitchen)</h3><pre>{html.escape(report.build_prop_patch)}</pre></div>
  </section>
</main>
<script>
function showTab(name, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  btn.classList.add('active');
}}
function filterRows(tableId, query) {{
  const q = (query || '').toLowerCase();
  document.querySelectorAll('#' + tableId + ' tbody tr').forEach(tr => {{
    tr.style.display = (tr.dataset.search || '').includes(q) ? '' : 'none';
  }});
}}
function filterDeps() {{
  const q = (document.getElementById('dep-search').value || '').toLowerCase();
  const l = document.getElementById('dep-layer').value;
  const s = document.getElementById('dep-status').value;
  document.querySelectorAll('#dep-table tbody tr').forEach(tr => {{
    const okQ = !q || (tr.dataset.search || '').includes(q);
    const okL = !l || tr.dataset.layer === l;
    const okS = !s || tr.dataset.status === s;
    tr.style.display = (okQ && okL && okS) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
