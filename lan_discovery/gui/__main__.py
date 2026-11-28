"""Entry point for the desktop app: `python -m lan_discovery.gui`."""
import argparse
import sys

from PySide6.QtWidgets import QApplication, QMessageBox

from .. import startup
from .window import MainWindow


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Discover devices on the local network (desktop app).")
    p.add_argument("--iface", help="adapter name to start on (default: the saved one, or the default route)")
    p.add_argument("--force-range", action="store_true", help="allow sweeping subnets larger than a /20")
    p.add_argument("-v", "--verbose", action="store_true")
    # Set internally when the app relaunches itself through the UAC prompt.
    p.add_argument("--elevated", metavar="DIR", help=argparse.SUPPRESS)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    # A windowed app may have no console, so also log to the data folder.
    startup.init_logging(args.verbose, to_file=True)

    # Elevation is settled before QApplication exists: if we relaunch, this
    # process exits without ever showing a window.
    status = startup.check_privileges(module="lan_discovery.gui", elevated=args.elevated)
    if status == startup.RELAUNCHED:
        return 0
    if status in (startup.DECLINED, startup.UNSUPPORTED):
        # instance() first: constructing a second QApplication in one process
        # aborts, so never assume there isn't one already.
        app = QApplication.instance() or QApplication(sys.argv)
        if status == startup.DECLINED:
            text = ("Administrator approval was declined.\n\n"
                    "Scanning needs raw network access, so the app cannot run without it.")
        else:
            text = ("This app needs administrator rights.\n\n"
                    "Please start it again as Administrator (or with sudo).")
        QMessageBox.critical(None, "LAN Device Discovery", text)
        return 1

    app = QApplication.instance() or QApplication(sys.argv)
    app.setApplicationName("LAN Device Discovery")

    try:
        session = startup.begin_session(iface=args.iface, force_range=args.force_range)
    except Exception as exc:
        QMessageBox.critical(None, "LAN Device Discovery",
                             f"Could not detect the network:\n\n{exc}")
        return 1

    window = MainWindow(session)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
