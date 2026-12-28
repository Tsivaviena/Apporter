from __future__ import annotations

import threading
from typing import List, Optional

from PySide6.QtCore import QThread, Signal

from ..analyzer.porting_analyzer import PortingAnalyzer
from ..exporter.bundle_exporter import export_all
from ..mio_kitchen import probe_mio_kitchen_project
from ..models import ModuleConfig, PortingReport, RomProject


class ProbeWorker(QThread):
    finished_probe = Signal(str, object)  # role ("source"|"target"), RomProject

    def __init__(self, role: str, path: str):
        super().__init__()
        self.role = role
        self.path = path

    def run(self) -> None:
        proj = probe_mio_kitchen_project(self.path)
        self.finished_probe.emit(self.role, proj)


class AnalyzeWorker(QThread):
    progress = Signal(int, str)
    log_line = Signal(str)
    finished_ok = Signal(object)  # PortingReport
    failed = Signal(str)

    def __init__(
        self,
        source: RomProject,
        target: RomProject,
        config: ModuleConfig,
        selected_apks: Optional[List[str]] = None,
    ):
        super().__init__()
        self.source = source
        self.target = target
        self.config = config
        self.selected_apks = selected_apks
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            analyzer = PortingAnalyzer()
            report = analyzer.analyze(
                source=self.source,
                target=self.target,
                config=self.config,
                selected_camera_apks=self.selected_apks,
                progress_cb=lambda pct, msg: self.progress.emit(pct, msg),
                log_cb=lambda msg: self.log_line.emit(msg),
                cancel_event=self.cancel_event,
            )
            self.finished_ok.emit(report)
        except Exception as exc:
            self.failed.emit(str(exc))


class ExportWorker(QThread):
    progress = Signal(int, str)
    log_line = Signal(str)
    finished_ok = Signal(object)  # PortingReport
    failed = Signal(str)

    def __init__(self, report: PortingReport, config: ModuleConfig):
        super().__init__()
        self.report = report
        self.config = config
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            updated = export_all(
                report=self.report,
                config=self.config,
                progress_cb=lambda pct, msg: self.progress.emit(pct, msg),
                log_cb=lambda msg: self.log_line.emit(msg),
                cancel_event=self.cancel_event,
            )
            self.finished_ok.emit(updated)
        except Exception as exc:
            self.failed.emit(str(exc))
