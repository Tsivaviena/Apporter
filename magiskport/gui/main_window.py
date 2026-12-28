from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QColor, QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import __app_name__, __version__
from ..config_store import RecentSession, load_settings, save_settings
from ..exporter.script_generator import populate_report_scripts
from ..models import (
    AnalysisLayer,
    BootloopVerdict,
    DependencyRecord,
    ExportDisposition,
    ExtractionMode,
    MatchStatus,
    ModuleConfig,
    PortingReport,
    RomProject,
)
from .workers import AnalyzeWorker, ExportWorker, ProbeWorker


def _fmt_size(n: int) -> str:
    if n <= 0:
        return "0 o"
    val = float(n)
    for u in ("o", "Ko", "Mo", "Go"):
        if val < 1024 or u == "Go":
            return f"{val:.1f} {u}" if u != "o" else f"{int(val)} o"
        val /= 1024.0
    return f"{n} o"


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{__app_name__} v{__version__} — Extraction MiuiCamera (MIO Kitchen)")
        self.resize(1320, 820)
        self.setMinimumSize(1024, 680)

        self._settings = load_settings()
        self.source_project: Optional[RomProject] = None
        self.target_project: Optional[RomProject] = None
        self.current_report: Optional[PortingReport] = None
        self._active_worker: Optional[object] = None
        self._probe_workers: List[ProbeWorker] = []
        self._table_records: List[DependencyRecord] = []

        self._build_ui()
        self._restore_paths()

    def _build_ui(self) -> None:
        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(235)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(14, 18, 14, 16)
        sb_layout.setSpacing(6)

        brand = QLabel(__app_name__)
        brand.setObjectName("title")
        sub = QLabel(f"v{__version__} • Ubuntu 25 • Offline")
        sub.setObjectName("subtitle")
        sb_layout.addWidget(brand)
        sb_layout.addWidget(sub)
        sb_layout.addSpacing(18)

        self.nav_buttons: List[QPushButton] = []
        nav_items = [
            "1. Projets MIO Kitchen",
            "2. Verdict & Écosystème",
            "3. Explorateur",
            "4. Génération & Exports",
        ]
        for idx, text in enumerate(nav_items):
            btn = QPushButton(text)
            btn.setObjectName("navBtn")
            btn.setProperty("active", "true" if idx == 0 else "false")
            btn.clicked.connect(lambda _=False, i=idx: self._switch_page(i))
            sb_layout.addWidget(btn)
            self.nav_buttons.append(btn)

        sb_layout.addStretch()
        self.btn_toggle_log = QPushButton("Afficher le journal")
        self.btn_toggle_log.clicked.connect(self._toggle_log_drawer)
        sb_layout.addWidget(self.btn_toggle_log)

        root_layout.addWidget(sidebar)

        # Right area: Stacked pages + progress bar + collapsible log
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(18, 16, 18, 12)
        right_layout.setSpacing(10)

        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_page_projects())
        self.stack.addWidget(self._build_page_dashboard())
        self.stack.addWidget(self._build_page_explorer())
        self.stack.addWidget(self._build_page_export())
        right_layout.addWidget(self.stack, 1)

        # Bottom status bar
        status_row = QHBoxLayout()
        self.lbl_status = QLabel("Prêt — Sélectionnez vos dossiers MIO Kitchen source et cible.")
        self.lbl_status.setObjectName("subtitle")
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFixedWidth(260)
        self.btn_cancel = QPushButton("Annuler")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self._cancel_active)
        status_row.addWidget(self.lbl_status, 1)
        status_row.addWidget(self.progress)
        status_row.addWidget(self.btn_cancel)
        right_layout.addLayout(status_row)

        self.log_box = QPlainTextEdit()
        self.log_box.setReadOnly(True)
        self.log_box.setMaximumHeight(130)
        self.log_box.setVisible(False)
        self.log_box.setPlaceholderText("Journal d'exécution hors-ligne…")
        right_layout.addWidget(self.log_box)

        root_layout.addWidget(right, 1)
        self.setCentralWidget(root)

    # ---------- Page 1: MIO Kitchen Projects ----------
    def _build_page_projects(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(12)

        hdr = QLabel("Projets MIO Kitchen (Source & Cible)")
        hdr.setObjectName("title")
        layout.addWidget(hdr)
        desc = QLabel(
            "Ouvrez le gestionnaire de fichiers pour sélectionner la racine de vos ROMs décompressées avec MIO Kitchen "
            "(system/, vendor/, product/, system_ext/, odm/, mi_ext/ et config/*_fs_config / *_file_contexts)."
        )
        desc.setWordWrap(True)
        desc.setObjectName("subtitle")
        layout.addWidget(desc)

        # Source picker
        src_box = QGroupBox("ROM Source (contenant MiuiCamera et ses briques MIUI)")
        src_l = QVBoxLayout(src_box)
        src_row = QHBoxLayout()
        self.edt_source = QLineEdit()
        self.edt_source.setPlaceholderText("Ex: /home/utilisateur/MIO/source_rom")
        self.edt_source.editingFinished.connect(lambda: self._probe("source", self.edt_source.text()))
        btn_src = QPushButton("Parcourir…")
        btn_src.clicked.connect(lambda: self._pick_dir("source", self.edt_source))
        src_row.addWidget(self.edt_source, 1)
        src_row.addWidget(btn_src)
        src_l.addLayout(src_row)
        self.lbl_source_info = QLabel("Aucun dossier sélectionné.")
        self.lbl_source_info.setObjectName("subtitle")
        src_l.addWidget(self.lbl_source_info)
        layout.addWidget(src_box)

        # Target picker
        tgt_box = QGroupBox("ROM Cible (comparaison croisée anti-bootloop)")
        tgt_l = QVBoxLayout(tgt_box)
        tgt_row = QHBoxLayout()
        self.edt_target = QLineEdit()
        self.edt_target.setPlaceholderText("Ex: /home/utilisateur/MIO/target_rom")
        self.edt_target.editingFinished.connect(lambda: self._probe("target", self.edt_target.text()))
        btn_tgt = QPushButton("Parcourir…")
        btn_tgt.clicked.connect(lambda: self._pick_dir("target", self.edt_target))
        tgt_row.addWidget(self.edt_target, 1)
        tgt_row.addWidget(btn_tgt)
        tgt_l.addLayout(tgt_row)
        self.lbl_target_info = QLabel("Aucun dossier sélectionné.")
        self.lbl_target_info.setObjectName("subtitle")
        tgt_l.addWidget(self.lbl_target_info)
        layout.addWidget(tgt_box)

        # Options & detected camera APKs
        mid_row = QHBoxLayout()
        cam_box = QGroupBox("APKs caméra détectées dans la source")
        cam_l = QVBoxLayout(cam_box)
        self.lst_cam_apks = QListWidget()
        self.lst_cam_apks.setMaximumHeight(130)
        cam_l.addWidget(self.lst_cam_apks)
        mid_row.addWidget(cam_box, 3)

        opt_box = QGroupBox("Mode d'extraction")
        opt_l = QVBoxLayout(opt_box)
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItem("Exhaustif sécurisé (recommandé — anti-bootloop)", ExtractionMode.EXHAUSTIVE_SAFE.value)
        self.cmb_mode.addItem("Exhaustif intégral (inclure aussi les divergents)", ExtractionMode.EXHAUSTIVE_FULL.value)
        opt_l.addWidget(self.cmb_mode)
        opt_hint = QLabel(
            "Dans tous les modes, TOUS les APKs MIUI, framework APKs/JARs, symlinks et dépendances sont extraits. "
            "En mode sécurisé, les fichiers noyau cible protégés vont dans reference_only/."
        )
        opt_hint.setWordWrap(True)
        opt_hint.setObjectName("subtitle")
        opt_l.addWidget(opt_hint)
        opt_l.addStretch()
        mid_row.addWidget(opt_box, 2)
        layout.addLayout(mid_row)

        action_row = QHBoxLayout()
        action_row.addStretch()
        self.btn_analyze = QPushButton("Lancer l'analyse exhaustive")
        self.btn_analyze.setObjectName("primary")
        self.btn_analyze.setMinimumHeight(40)
        self.btn_analyze.clicked.connect(self._start_analysis)
        action_row.addWidget(self.btn_analyze)
        layout.addLayout(action_row)
        layout.addStretch()
        return page

    # ---------- Page 2: Dashboard / Verdict ----------
    def _build_page_dashboard(self) -> QWidget:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        inner = QWidget()
        layout = QVBoxLayout(inner)
        layout.setSpacing(12)

        hdr = QLabel("Tableau de bord — Verdict & Écosystème MIUI")
        hdr.setObjectName("title")
        layout.addWidget(hdr)

        # Verdict banner
        self.verdict_card = QFrame()
        self.verdict_card.setObjectName("card")
        vl = QVBoxLayout(self.verdict_card)
        self.lbl_verdict_title = QLabel("Aucune analyse exécutée.")
        self.lbl_verdict_title.setStyleSheet("font-size: 16px; font-weight: 700;")
        self.lbl_verdict_sub = QLabel("Lancez d'abord une analyse depuis l'onglet Projets MIO Kitchen.")
        self.lbl_verdict_sub.setObjectName("subtitle")
        self.lbl_verdict_sub.setWordWrap(True)
        self.lbl_verdict_reasons = QLabel("")
        self.lbl_verdict_reasons.setWordWrap(True)
        vl.addWidget(self.lbl_verdict_title)
        vl.addWidget(self.lbl_verdict_sub)
        vl.addWidget(self.lbl_verdict_reasons)
        layout.addWidget(self.verdict_card)

        # KPI Grid
        kpi_grid = QGridLayout()
        self.kpis = {}
        kpi_specs = [
            ("score", "Score préparation"),
            ("included", "Inclus (Magisk + ROM)"),
            ("ref", "Protégés reference_only"),
            ("critical", "Conflits critiques"),
            ("apks", "APKs / JARs extraits"),
            ("noise", "Bruit filtré"),
        ]
        for idx, (key, title) in enumerate(kpi_specs):
            card = QFrame()
            card.setObjectName("card")
            cl = QVBoxLayout(card)
            t = QLabel(title)
            t.setObjectName("subtitle")
            v = QLabel("—")
            v.setObjectName("kpiValue")
            cl.addWidget(t)
            cl.addWidget(v)
            self.kpis[key] = v
            kpi_grid.addWidget(card, idx // 3, idx % 3)
        layout.addLayout(kpi_grid)

        # Ecosystem APKs table
        eco_box = QGroupBox("Écosystème APKs MIUI, ressources & framework JARs découverts")
        el = QVBoxLayout(eco_box)
        self.tbl_eco = QTableWidget(0, 5)
        self.tbl_eco.setHorizontalHeaderLabels(["Criticité", "Chemin / Package", "Rôle fonctionnel", "Découvert via", "Alerte"])
        self.tbl_eco.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tbl_eco.setAlternatingRowColors(True)
        self.tbl_eco.setMinimumHeight(210)
        el.addWidget(self.tbl_eco)
        layout.addWidget(eco_box)

        # Lens diagnostics table
        lens_box = QGroupBox("Diagnostic multi-lens & modes caméra")
        ll = QVBoxLayout(lens_box)
        self.tbl_lens = QTableWidget(0, 4)
        self.tbl_lens.setHorizontalHeaderLabels(["Catégorie", "Fonctionnalité", "Statut", "Détail factuel"])
        self.tbl_lens.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tbl_lens.setAlternatingRowColors(True)
        self.tbl_lens.setMinimumHeight(210)
        ll.addWidget(self.tbl_lens)
        layout.addWidget(lens_box)

        scroll.setWidget(inner)
        return scroll

    # ---------- Page 3: Explorer ----------
    def _build_page_explorer(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(10)

        hdr = QLabel("Explorateur exhaustif des dépendances")
        hdr.setObjectName("title")
        layout.addWidget(hdr)

        filter_row = QHBoxLayout()
        self.edt_search = QLineEdit()
        self.edt_search.setPlaceholderText("Rechercher un APK, .so, HAL, XML, contexte SELinux, symlink…")
        self.edt_search.textChanged.connect(self._refresh_explorer_table)
        self.cmb_layer = QComboBox()
        self.cmb_layer.addItem("Toutes les couches", "")
        for layer in AnalysisLayer:
            self.cmb_layer.addItem(layer.label, layer.value)
        self.cmb_layer.currentIndexChanged.connect(self._refresh_explorer_table)
        self.cmb_status = QComboBox()
        self.cmb_status.addItem("Tous les statuts", "")
        for st in MatchStatus:
            self.cmb_status.addItem(st.label, st.value)
        self.cmb_status.currentIndexChanged.connect(self._refresh_explorer_table)
        filter_row.addWidget(self.edt_search, 1)
        filter_row.addWidget(self.cmb_layer)
        filter_row.addWidget(self.cmb_status)
        layout.addLayout(filter_row)

        bulk_row = QHBoxLayout()
        btn_inc_all = QPushButton("Tout inclure (filtrés)")
        btn_inc_all.clicked.connect(lambda: self._bulk_set_included(True))
        btn_exc_all = QPushButton("Tout exclure (filtrés)")
        btn_exc_all.clicked.connect(lambda: self._bulk_set_included(False))
        bulk_row.addWidget(btn_inc_all)
        bulk_row.addWidget(btn_exc_all)
        bulk_row.addStretch()
        self.lbl_table_count = QLabel("0 élément(s)")
        self.lbl_table_count.setObjectName("subtitle")
        bulk_row.addWidget(self.lbl_table_count)
        layout.addLayout(bulk_row)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self.tbl_deps = QTableWidget(0, 7)
        self.tbl_deps.setHorizontalHeaderLabels(
            ["Inclure", "Statut", "Élément", "Chemin ROM", "Type", "SELinux / Mode", "Destination"]
        )
        self.tbl_deps.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.tbl_deps.horizontalHeader().setStretchLastSection(True)
        self.tbl_deps.setAlternatingRowColors(True)
        self.tbl_deps.itemSelectionChanged.connect(self._on_dep_selected)
        self.tbl_deps.itemChanged.connect(self._on_dep_check_changed)
        splitter.addWidget(self.tbl_deps)

        self.txt_detail = QPlainTextEdit()
        self.txt_detail.setReadOnly(True)
        self.txt_detail.setMaximumHeight(175)
        self.txt_detail.setPlaceholderText("Sélectionnez une ligne pour afficher la chaîne de causalité, SHA-256 et justification anti-bootloop.")
        splitter.addWidget(self.txt_detail)
        layout.addWidget(splitter, 1)
        return page

    # ---------- Page 4: Generation & Exports ----------
    def _build_page_export(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setSpacing(10)

        hdr = QLabel("Génération & Triple Export")
        hdr.setObjectName("title")
        layout.addWidget(hdr)

        cfg_box = QGroupBox("Paramètres du module Magisk et dossier de sortie")
        form = QFormLayout(cfg_box)
        self.edt_mod_id = QLineEdit("miui_camera_port")
        self.edt_mod_name = QLineEdit("MiuiCamera Port")
        self.edt_mod_ver = QLineEdit("v1.0")
        out_row = QHBoxLayout()
        self.edt_output = QLineEdit()
        btn_out = QPushButton("Choisir…")
        btn_out.clicked.connect(lambda: self._pick_dir("output", self.edt_output))
        out_row.addWidget(self.edt_output, 1)
        out_row.addWidget(btn_out)
        form.addRow("ID module :", self.edt_mod_id)
        form.addRow("Nom affiché :", self.edt_mod_name)
        form.addRow("Version :", self.edt_mod_ver)
        form.addRow("Dossier de sortie :", out_row)

        opts_row = QHBoxLayout()
        self.chk_zip = QCheckBox("Module Magisk (.zip)")
        self.chk_zip.setChecked(True)
        self.chk_rom = QCheckBox("Arborescence MIO Kitchen + reference_only/")
        self.chk_rom.setChecked(True)
        self.chk_rep = QCheckBox("Rapports TXT / JSON / HTML interactif")
        self.chk_rep.setChecked(True)
        self.chk_resetprop = QCheckBox("Inclure post-fs-data.sh (resetprop)")
        opts_row.addWidget(self.chk_zip)
        opts_row.addWidget(self.chk_rom)
        opts_row.addWidget(self.chk_rep)
        opts_row.addWidget(self.chk_resetprop)
        form.addRow("Exports :", opts_row)
        layout.addWidget(cfg_box)

        # Preview tabs
        self.preview_tabs = QTabWidget()
        self.pre_customize = self._make_preview_tab("customize.sh")
        self.pre_sepolicy = self._make_preview_tab("sepolicy.rule")
        self.pre_prop = self._make_preview_tab("system.prop")
        self.pre_fs = self._make_preview_tab("fs_config.patch")
        self.pre_fc = self._make_preview_tab("file_contexts.patch")
        self.pre_bprop = self._make_preview_tab("build.prop.patch")
        layout.addWidget(self.preview_tabs, 1)

        btn_row = QHBoxLayout()
        self.btn_refresh_pre = QPushButton("Actualiser les aperçus")
        self.btn_refresh_pre.clicked.connect(self._refresh_script_previews)
        self.btn_open_out = QPushButton("Ouvrir le dossier de sortie")
        self.btn_open_out.clicked.connect(self._open_output_dir)
        self.btn_open_html = QPushButton("Ouvrir le rapport HTML")
        self.btn_open_html.setEnabled(False)
        self.btn_open_html.clicked.connect(self._open_html_report)
        self.btn_export = QPushButton("Générer les exports")
        self.btn_export.setObjectName("success")
        self.btn_export.setMinimumHeight(40)
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self._start_export)
        btn_row.addWidget(self.btn_refresh_pre)
        btn_row.addStretch()
        btn_row.addWidget(self.btn_open_out)
        btn_row.addWidget(self.btn_open_html)
        btn_row.addWidget(self.btn_export)
        layout.addLayout(btn_row)
        return page

    def _make_preview_tab(self, title: str) -> QPlainTextEdit:
        ed = QPlainTextEdit()
        ed.setReadOnly(True)
        ed.setStyleSheet("font-family: 'Ubuntu Mono', monospace; font-size: 12px;")
        self.preview_tabs.addTab(ed, title)
        return ed

    # ---------- Helpers ----------
    def _switch_page(self, idx: int) -> None:
        self.stack.setCurrentIndex(idx)
        for i, b in enumerate(self.nav_buttons):
            b.setProperty("active", "true" if i == idx else "false")
            b.style().unpolish(b)
            b.style().polish(b)

    def _toggle_log_drawer(self) -> None:
        vis = not self.log_box.isVisible()
        self.log_box.setVisible(vis)
        self.btn_toggle_log.setText("Masquer le journal" if vis else "Afficher le journal")

    def _append_log(self, msg: str) -> None:
        self.log_box.appendPlainText(msg)

    def _restore_paths(self) -> None:
        self.edt_source.setText(self._settings.last_source_root or "")
        self.edt_target.setText(self._settings.last_target_root or "")
        self.edt_output.setText(self._settings.last_output_dir or os.path.expanduser("~/MagiskPort_Exports"))
        mode_idx = 1 if self._settings.extraction_mode == ExtractionMode.EXHAUSTIVE_FULL.value else 0
        self.cmb_mode.setCurrentIndex(mode_idx)
        if self.edt_source.text():
            self._probe("source", self.edt_source.text())
        if self.edt_target.text():
            self._probe("target", self.edt_target.text())

    def _pick_dir(self, role: str, target_edit: QLineEdit) -> None:
        start = target_edit.text().strip() or os.path.expanduser("~")
        chosen = QFileDialog.getExistingDirectory(self, "Sélectionner un dossier", start)
        if not chosen:
            return
        target_edit.setText(chosen)
        if role == "source":
            self._settings.last_source_root = chosen
            save_settings(self._settings)
            self._probe(role, chosen)
        elif role == "target":
            self._settings.last_target_root = chosen
            save_settings(self._settings)
            self._probe(role, chosen)
        else:
            self._settings.last_output_dir = chosen
            save_settings(self._settings)

    def _probe(self, role: str, path: str) -> None:
        p = path.strip()
        if not p:
            return
        worker = ProbeWorker(role, p)
        worker.finished_probe.connect(self._on_probe_done)
        self._probe_workers.append(worker)
        worker.start()

    def _on_probe_done(self, role: str, proj: RomProject) -> None:
        if role == "source":
            self.source_project = proj
            if proj.is_valid:
                fs = "✓ fs_config" if proj.has_fs_config else "○ fs_config"
                fc = "✓ file_contexts" if proj.has_file_contexts else "○ file_contexts"
                sar = "SAR" if proj.is_sar else "classique"
                self.lbl_source_info.setText(
                    f"{proj.summary_label} • {sar} • Partitions : {', '.join(proj.partitions.keys())} • {fs} • {fc}"
                )
                self.lst_cam_apks.clear()
                for apk in proj.detected_camera_apks:
                    item = QListWidgetItem(apk)
                    item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                    item.setCheckState(Qt.CheckState.Checked)
                    self.lst_cam_apks.addItem(item)
            else:
                self.lbl_source_info.setText("⚠ " + " | ".join(proj.warnings))
        else:
            self.target_project = proj
            if proj.is_valid:
                fs = "✓ fs_config" if proj.has_fs_config else "○ fs_config"
                fc = "✓ file_contexts" if proj.has_file_contexts else "○ file_contexts"
                sar = "SAR" if proj.is_sar else "classique"
                self.lbl_target_info.setText(
                    f"{proj.summary_label} • {sar} • Partitions : {', '.join(proj.partitions.keys())} • {fs} • {fc}"
                )
            else:
                self.lbl_target_info.setText("⚠ " + " | ".join(proj.warnings))

    def _build_config(self) -> ModuleConfig:
        mode_val = self.cmb_mode.currentData()
        mode = ExtractionMode.EXHAUSTIVE_FULL if mode_val == ExtractionMode.EXHAUSTIVE_FULL.value else ExtractionMode.EXHAUSTIVE_SAFE
        return ModuleConfig(
            module_id=self.edt_mod_id.text().strip() or "miui_camera_port",
            module_name=self.edt_mod_name.text().strip() or "MiuiCamera Port",
            version=self.edt_mod_ver.text().strip() or "v1.0",
            output_dir=self.edt_output.text().strip() or os.path.expanduser("~/MagiskPort_Exports"),
            extraction_mode=mode,
            include_post_fs_resetprop=self.chk_resetprop.isChecked(),
            export_magisk_zip=self.chk_zip.isChecked(),
            export_rom_tree=self.chk_rom.isChecked(),
            export_reference_only=True,
            export_reports=self.chk_rep.isChecked(),
        )

    def _set_busy(self, busy: bool) -> None:
        self.btn_analyze.setEnabled(not busy)
        self.btn_export.setEnabled((not busy) and self.current_report is not None)
        self.btn_cancel.setEnabled(busy)

    def _cancel_active(self) -> None:
        if self._active_worker and hasattr(self._active_worker, "cancel"):
            self._active_worker.cancel()  # type: ignore[attr-defined]
            self.lbl_status.setText("Annulation en cours…")

    def _start_analysis(self) -> None:
        if not self.source_project or not self.source_project.is_valid:
            QMessageBox.warning(self, __app_name__, "Veuillez sélectionner un dossier MIO Kitchen source valide.")
            return
        if not self.target_project or not self.target_project.is_valid:
            QMessageBox.warning(self, __app_name__, "Veuillez sélectionner un dossier MIO Kitchen cible valide.")
            return

        selected_apks = []
        for i in range(self.lst_cam_apks.count()):
            it = self.lst_cam_apks.item(i)
            if it.checkState() == Qt.CheckState.Checked:
                selected_apks.append(it.text())

        cfg = self._build_config()
        self._set_busy(True)
        self.progress.setValue(0)
        self.log_box.clear()

        worker = AnalyzeWorker(self.source_project, self.target_project, cfg, selected_apks or None)
        worker.progress.connect(lambda p, m: (self.progress.setValue(p), self.lbl_status.setText(m)))
        worker.log_line.connect(self._append_log)
        worker.finished_ok.connect(self._on_analysis_done)
        worker.failed.connect(self._on_worker_error)
        self._active_worker = worker
        worker.start()

    def _on_analysis_done(self, report: PortingReport) -> None:
        self.current_report = report
        self._active_worker = None
        self._set_busy(False)
        self._populate_dashboard(report)
        self._refresh_explorer_table()
        self._refresh_script_previews()
        self._switch_page(1)

    def _populate_dashboard(self, report: PortingReport) -> None:
        c = report.counts()
        self.kpis["score"].setText(f"{report.readiness_score}/100")
        self.kpis["included"].setText(str(c["included_magisk"]))
        self.kpis["ref"].setText(str(c["reference_only"]))
        self.kpis["critical"].setText(str(c["critical"]))
        self.kpis["apks"].setText(str(c["apks_total"]))
        self.kpis["noise"].setText(str(c["filtered_noise"]))

        color = {
            BootloopVerdict.SAFE: "#22C55E",
            BootloopVerdict.CAUTION: "#F59E0B",
            BootloopVerdict.RISKY: "#EF4444",
        }[report.bootloop_verdict]
        self.verdict_card.setStyleSheet(f"QFrame#card {{ border-left: 4px solid {color}; }}")
        self.lbl_verdict_title.setText(report.bootloop_verdict.label)
        self.lbl_verdict_title.setStyleSheet(f"font-size: 16px; font-weight: 700; color: {color};")
        self.lbl_verdict_sub.setText(
            f"{report.platform_comparison} • {report.transitive_passes} passe(s) BFS • Mode : {report.extraction_mode.label}"
        )
        lines = [f"• {r}" for r in report.verdict_reasons]
        lines += [f"→ {a}" for a in report.decision_actions]
        self.lbl_verdict_reasons.setText("\n".join(lines))

        self.tbl_eco.setRowCount(len(report.apk_profiles))
        for r, p in enumerate(report.apk_profiles):
            self.tbl_eco.setItem(r, 0, QTableWidgetItem(p.role_criticality))
            self.tbl_eco.setItem(r, 1, QTableWidgetItem(f"{p.rel_path}\n({p.package_name})"))
            self.tbl_eco.setItem(r, 2, QTableWidgetItem(p.role_label))
            self.tbl_eco.setItem(r, 3, QTableWidgetItem(", ".join(p.discovered_from[:3]) or "—"))
            alert = p.collision_warning or (f"{len(p.symlinks_resolved)} symlink(s) résolu(s)" if p.symlinks_resolved else "OK")
            self.tbl_eco.setItem(r, 4, QTableWidgetItem(alert))

        self.tbl_lens.setRowCount(len(report.feature_diagnostics))
        for r, fd in enumerate(report.feature_diagnostics):
            self.tbl_lens.setItem(r, 0, QTableWidgetItem(fd.category))
            self.tbl_lens.setItem(r, 1, QTableWidgetItem(fd.name))
            self.tbl_lens.setItem(r, 2, QTableWidgetItem(fd.status.label))
            self.tbl_lens.setItem(r, 3, QTableWidgetItem(fd.detail))

    def _refresh_explorer_table(self) -> None:
        if not self.current_report:
            return
        q = self.edt_search.text().strip().lower()
        layer_f = self.cmb_layer.currentData()
        status_f = self.cmb_status.currentData()

        filtered = []
        for d in self.current_report.dependencies:
            if layer_f and d.layer.value != layer_f:
                continue
            if status_f and d.status.value != status_f:
                continue
            if q:
                blob = f"{d.name} {d.rom_rel_path} {d.kind.label} {d.se_context} {' '.join(d.required_by)} {d.note}".lower()
                if q not in blob:
                    continue
            filtered.append(d)

        self._table_records = filtered
        self.lbl_table_count.setText(f"{len(filtered)} élément(s)")
        self.tbl_deps.blockSignals(True)
        self.tbl_deps.setRowCount(len(filtered))
        for r, d in enumerate(filtered):
            chk_item = QTableWidgetItem()
            chk_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            chk_item.setCheckState(Qt.CheckState.Checked if d.included else Qt.CheckState.Unchecked)
            self.tbl_deps.setItem(r, 0, chk_item)

            st_item = QTableWidgetItem(d.status.label)
            st_col = {
                MatchStatus.CRITICAL_CONFLICT: "#EF4444",
                MatchStatus.MISSING: "#F59E0B",
                MatchStatus.PROTECTED_TARGET: "#818CF8",
                MatchStatus.MISMATCH: "#38BDF8",
                MatchStatus.MATCH: "#22C55E",
            }.get(d.status, "#E6EDF3")
            st_item.setForeground(QColor(st_col))
            self.tbl_deps.setItem(r, 1, st_item)

            name_txt = d.name + (" [symlink]" if d.is_symlink else "") + (" [synthétisé]" if d.virtual_content is not None else "")
            self.tbl_deps.setItem(r, 2, QTableWidgetItem(name_txt))
            self.tbl_deps.setItem(r, 3, QTableWidgetItem(d.rom_rel_path or "—"))
            self.tbl_deps.setItem(r, 4, QTableWidgetItem(d.kind.label))
            self.tbl_deps.setItem(r, 5, QTableWidgetItem(f"{d.file_mode} • {d.se_context}"))
            self.tbl_deps.setItem(r, 6, QTableWidgetItem(d.disposition.label))
        self.tbl_deps.blockSignals(False)

    def _on_dep_check_changed(self, item: QTableWidgetItem) -> None:
        if item.column() != 0:
            return
        row = item.row()
        if 0 <= row < len(self._table_records):
            rec = self._table_records[row]
            rec.included = item.checkState() == Qt.CheckState.Checked
            if rec.included and rec.disposition == ExportDisposition.EXTRACT_REFERENCE_ONLY:
                rec.disposition = ExportDisposition.INCLUDE_IN_MAGISK

    def _bulk_set_included(self, included: bool) -> None:
        for rec in self._table_records:
            rec.included = included
        self._refresh_explorer_table()

    def _on_dep_selected(self) -> None:
        rows = self.tbl_deps.selectionModel().selectedRows()
        if not rows:
            return
        row = rows[0].row()
        if row < 0 or row >= len(self._table_records):
            return
        d = self._table_records[row]
        lines = [
            f"Élément      : {d.name} ({d.kind.label})",
            f"Chemin ROM   : {d.rom_rel_path or '—'} | Chemin Magisk : {d.magisk_rel_path or '—'}",
            f"Taille       : source {_fmt_size(d.source_size)} | cible {_fmt_size(d.target_size)}",
            f"SHA-256 src  : {d.source_sha256 or '—'}",
            f"SHA-256 tgt  : {d.target_sha256 or '—'}",
            f"Permissions  : {d.uid}:{d.gid} mode {d.file_mode} | SELinux : {d.se_context} ({d.se_context_source})",
            f"Requis par   : {', '.join(d.required_by) or '—'}",
            f"Découverte   : {d.discovery_reason or '—'}",
            f"Décision     : {d.decision_label} — {d.decision_reason}",
        ]
        if d.is_symlink:
            lines.append(f"Symlink      : -> {d.symlink_target} (résolu : {d.source_path})")
        if d.dt_needed:
            lines.append(f"DT_NEEDED    : {', '.join(d.dt_needed)}")
        self.txt_detail.setPlainText("\n".join(lines))

    def _refresh_script_previews(self) -> None:
        if not self.current_report:
            return
        populate_report_scripts(self.current_report, self._build_config(), self.target_project)
        self.pre_customize.setPlainText(self.current_report.customize_sh)
        self.pre_sepolicy.setPlainText(self.current_report.sepolicy_rule)
        self.pre_prop.setPlainText(self.current_report.system_prop)
        self.pre_fs.setPlainText(self.current_report.fs_config_patch)
        self.pre_fc.setPlainText(self.current_report.file_contexts_patch)
        self.pre_bprop.setPlainText(self.current_report.build_prop_patch)

    def _start_export(self) -> None:
        if not self.current_report:
            return
        cfg = self._build_config()
        self._settings.last_output_dir = cfg.output_dir
        self._settings.extraction_mode = cfg.extraction_mode.value
        save_settings(self._settings)
        self._set_busy(True)
        self.progress.setValue(0)

        worker = ExportWorker(self.current_report, cfg)
        worker.progress.connect(lambda p, m: (self.progress.setValue(p), self.lbl_status.setText(m)))
        worker.log_line.connect(self._append_log)
        worker.finished_ok.connect(self._on_export_done)
        worker.failed.connect(self._on_worker_error)
        self._active_worker = worker
        worker.start()

    def _on_export_done(self, report: PortingReport) -> None:
        self.current_report = report
        self._active_worker = None
        self._set_busy(False)
        counts = report.counts()
        self._settings.recent_sessions.insert(
            0,
            RecentSession(
                source_root=report.source_root,
                target_root=report.target_root,
                output_dir=self.edt_output.text().strip(),
                verdict=report.bootloop_verdict.value,
                score=report.readiness_score,
                total_deps=counts["total"],
                created_at=report.created_at,
            ),
        )
        save_settings(self._settings)
        self.btn_open_html.setEnabled(bool(report.exported_report_html and os.path.isfile(report.exported_report_html)))
        msg_parts = ["Exports générés avec succès :"]
        if report.exported_zip_path:
            msg_parts.append(f"• Module Magisk : {report.exported_zip_path} ({_fmt_size(report.exported_zip_size)})")
        if report.exported_rom_tree_dir:
            msg_parts.append(f"• Arborescence MIO Kitchen : {report.exported_rom_tree_dir}")
        if report.exported_report_html:
            msg_parts.append(f"• Rapport HTML interactif : {report.exported_report_html}")
        QMessageBox.information(self, __app_name__, "\n".join(msg_parts))

    def _on_worker_error(self, err: str) -> None:
        self._active_worker = None
        self._set_busy(False)
        self.lbl_status.setText(f"Erreur : {err}")
        self._append_log(f"[ERREUR] {err}")
        QMessageBox.critical(self, __app_name__, err)

    def _open_output_dir(self) -> None:
        out = self.edt_output.text().strip()
        if out:
            Path(out).mkdir(parents=True, exist_ok=True)
            QDesktopServices.openUrl(QUrl.fromLocalFile(out))

    def _open_html_report(self) -> None:
        if self.current_report and self.current_report.exported_report_html:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self.current_report.exported_report_html))
