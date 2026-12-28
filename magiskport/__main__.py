from __future__ import annotations

import os
import sys

_CLI_SUBCOMMANDS = {"probe", "analyze", "-h", "--help"}


def _launch_gui() -> int:
    # Friendly Wayland / XCB fallback for Ubuntu 25.x GNOME sessions
    if "QT_QPA_PLATFORM" not in os.environ:
        session = os.environ.get("XDG_SESSION_TYPE", "").lower()
        if session == "wayland":
            os.environ["QT_QPA_PLATFORM"] = "wayland;xcb"

    try:
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print(
            "PySide6 n'est pas installé. Lancez './install_ubuntu.sh' ou utilisez le mode CLI :\n"
            "  python3 -m magiskport --help",
            file=sys.stderr,
        )
        return 1

    from magiskport import __app_name__
    from magiskport.gui.main_window import MainWindow
    from magiskport.gui.theme import DARK_QSS

    app = QApplication(sys.argv)
    app.setApplicationName(__app_name__)
    app.setOrganizationName("APP PORTER")
    app.setStyleSheet(DARK_QSS)

    win = MainWindow()
    win.show()
    return app.exec()


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] in _CLI_SUBCOMMANDS:
        from magiskport.cli import main as cli_main

        return cli_main(sys.argv[1:])
    return _launch_gui()


if __name__ == "__main__":
    raise SystemExit(main())
