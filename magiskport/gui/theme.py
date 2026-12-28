from __future__ import annotations

DARK_QSS = """
QMainWindow, QWidget {
    background-color: #0D1117;
    color: #E6EDF3;
    font-family: 'Ubuntu', 'Noto Sans', 'Segoe UI', sans-serif;
    font-size: 13px;
}
QFrame#sidebar {
    background-color: #161B22;
    border-right: 1px solid #30363D;
}
QFrame#card, QGroupBox {
    background-color: #161B22;
    border: 1px solid #30363D;
    border-radius: 10px;
    padding: 12px;
}
QGroupBox {
    margin-top: 10px;
    font-weight: 600;
    color: #E6EDF3;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: #38BDF8;
}
QLabel#title {
    font-size: 20px;
    font-weight: 700;
    color: #E6EDF3;
}
QLabel#subtitle {
    font-size: 12px;
    color: #8B949E;
}
QLabel#kpiValue {
    font-size: 26px;
    font-weight: 700;
    color: #E6EDF3;
}
QLabel#pillOk {
    background-color: rgba(34, 197, 94, 0.16);
    color: #22C55E;
    border: 1px solid rgba(34, 197, 94, 0.35);
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#pillWarn {
    background-color: rgba(245, 158, 11, 0.16);
    color: #F59E0B;
    border: 1px solid rgba(245, 158, 11, 0.35);
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#pillErr {
    background-color: rgba(239, 68, 68, 0.16);
    color: #EF4444;
    border: 1px solid rgba(239, 68, 68, 0.35);
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}
QLabel#pillInfo {
    background-color: rgba(56, 189, 248, 0.16);
    color: #38BDF8;
    border: 1px solid rgba(56, 189, 248, 0.35);
    border-radius: 10px;
    padding: 3px 9px;
    font-size: 11px;
    font-weight: 600;
}
QPushButton {
    background-color: #21262D;
    color: #E6EDF3;
    border: 1px solid #30363D;
    border-radius: 8px;
    padding: 8px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background-color: #292E36;
    border-color: #484F58;
}
QPushButton:disabled {
    color: #484F58;
    background-color: #161B22;
}
QPushButton#primary {
    background-color: #38BDF8;
    color: #06131F;
    border: 1px solid #38BDF8;
}
QPushButton#primary:hover {
    background-color: #7DD3FC;
}
QPushButton#success {
    background-color: #22C55E;
    color: #051A0D;
    border: 1px solid #22C55E;
}
QPushButton#navBtn {
    text-align: left;
    padding: 10px 14px;
    border: none;
    border-radius: 8px;
    background-color: transparent;
    color: #8B949E;
    font-weight: 600;
}
QPushButton#navBtn:hover {
    background-color: #1F2630;
    color: #E6EDF3;
}
QPushButton#navBtn[active="true"] {
    background-color: rgba(56, 189, 248, 0.15);
    color: #38BDF8;
    border-left: 3px solid #38BDF8;
}
QLineEdit, QComboBox, QPlainTextEdit, QTextEdit, QListWidget {
    background-color: #090D12;
    color: #E6EDF3;
    border: 1px solid #30363D;
    border-radius: 8px;
    padding: 7px 10px;
}
QLineEdit:focus, QComboBox:focus, QPlainTextEdit:focus {
    border-color: #38BDF8;
}
QTableWidget {
    background-color: #0D1117;
    alternate-background-color: #131820;
    border: 1px solid #30363D;
    border-radius: 8px;
    gridline-color: #21262D;
}
QHeaderView::section {
    background-color: #161B22;
    color: #8B949E;
    border: none;
    border-bottom: 1px solid #30363D;
    padding: 8px;
    font-weight: 600;
}
QTabWidget::pane {
    border: 1px solid #30363D;
    border-radius: 8px;
    background-color: #161B22;
}
QTabBar::tab {
    background-color: #161B22;
    color: #8B949E;
    border: 1px solid #30363D;
    border-bottom: none;
    padding: 8px 14px;
    margin-right: 4px;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    font-weight: 600;
}
QTabBar::tab:selected {
    background-color: #0D1117;
    color: #38BDF8;
}
QProgressBar {
    background-color: #161B22;
    border: 1px solid #30363D;
    border-radius: 6px;
    text-align: center;
    height: 16px;
}
QProgressBar::chunk {
    background-color: #38BDF8;
    border-radius: 5px;
}
QCheckBox {
    spacing: 8px;
}
"""
