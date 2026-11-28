"""The main window: adapter picker, scan controls, device table, export."""
import logging
import threading
import time

from PySide6.QtCore import Qt, QTimer, Slot
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFrame,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QProgressBar, QPushButton, QSpinBox, QTableView, QVBoxLayout, QWidget,
)

from .. import startup
from ..dhcp import stop_dhcp_listener
from ..network import list_adapters
from ..scanner import STAGE_PASS, TOTAL_STEPS
from .export import write_csv, write_json
from .model import DeviceFilter, DeviceModel
from .settings import load_settings, save_settings
from .worker import ScanWorker, start_scan

log = logging.getLogger("lan_discovery")


class MainWindow(QMainWindow):
    def __init__(self, session):
        super().__init__()
        self.session = session
        self.settings = load_settings()
        self.thread = None
        self.worker = None
        self.cancel = None
        self.last_scan = None

        self.setWindowTitle("LAN Device Discovery")
        self.resize(1100, 620)

        self.model = DeviceModel(self)
        self.proxy = DeviceFilter(self)
        self.proxy.setSourceModel(self.model)

        # Before _restore_settings(), which sets the spin boxes and so fires
        # valueChanged -> _reschedule() while the window is still being built.
        self.rescan_timer = QTimer(self)
        self.rescan_timer.setSingleShot(True)
        self.rescan_timer.timeout.connect(self.start_scan)

        self._build_ui()
        self._build_menu()
        self._restore_settings()

        if not self.session.use_pcap:
            self._show_npcap_notice()
        self._set_scanning(False)
        self._update_status("Ready.")

    # ---------- layout ----------
    def _build_ui(self):
        central = QWidget()
        outer = QVBoxLayout(central)

        # Npcap notice, hidden unless it is needed.
        self.notice = QLabel()
        self.notice.setWordWrap(True)
        self.notice.setOpenExternalLinks(True)
        self.notice.setFrameShape(QFrame.StyledPanel)
        self.notice.setStyleSheet(
            "QLabel { background: #fff4e5; border: 1px solid #f0c38a; padding: 8px; }")
        self.notice.hide()
        outer.addWidget(self.notice)

        controls = QHBoxLayout()
        controls.addWidget(QLabel("Adapter:"))
        self.adapter_box = QComboBox()
        self.adapter_box.setMinimumWidth(260)
        controls.addWidget(self.adapter_box)

        controls.addWidget(QLabel("Passes:"))
        self.passes_box = QSpinBox()
        self.passes_box.setRange(1, 10)
        controls.addWidget(self.passes_box)

        controls.addWidget(QLabel("Timeout:"))
        self.timeout_box = QDoubleSpinBox()
        self.timeout_box.setRange(0.5, 30.0)
        self.timeout_box.setSingleStep(0.5)
        self.timeout_box.setSuffix(" s")
        controls.addWidget(self.timeout_box)

        controls.addWidget(QLabel("Listen:"))
        self.listen_box = QDoubleSpinBox()
        self.listen_box.setRange(0.0, 300.0)
        self.listen_box.setSingleStep(5.0)
        self.listen_box.setSuffix(" s")
        controls.addWidget(self.listen_box)

        controls.addStretch(1)

        self.scan_button = QPushButton("Scan")
        self.scan_button.setDefault(True)
        self.scan_button.clicked.connect(self.start_scan)
        controls.addWidget(self.scan_button)

        self.stop_button = QPushButton("Stop")
        self.stop_button.clicked.connect(self.stop_scan)
        controls.addWidget(self.stop_button)
        outer.addLayout(controls)

        second = QHBoxLayout()
        self.auto_box = QCheckBox("Rescan every")
        self.auto_box.toggled.connect(self._auto_rescan_toggled)
        second.addWidget(self.auto_box)

        self.interval_box = QSpinBox()
        self.interval_box.setRange(10, 86400)
        self.interval_box.setSuffix(" s")
        self.interval_box.valueChanged.connect(lambda _: self._reschedule())
        second.addWidget(self.interval_box)

        second.addSpacing(24)
        second.addWidget(QLabel("Filter:"))
        self.filter_box = QLineEdit()
        self.filter_box.setPlaceholderText("IP, MAC, vendor, hostname ...")
        self.filter_box.setClearButtonEnabled(True)
        self.filter_box.textChanged.connect(self._filter_changed)
        second.addWidget(self.filter_box, 1)
        outer.addLayout(second)

        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.AscendingOrder)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        # The row tints carry the meaning, so alternating colours would fight them.
        self.table.setAlternatingRowColors(False)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(True)
        for column in range(5):
            header.setSectionResizeMode(column, QHeaderView.ResizeToContents)
        outer.addWidget(self.table, 1)

        self.progress = QProgressBar()
        self.progress.setRange(0, TOTAL_STEPS)
        self.progress.setTextVisible(True)
        outer.addWidget(self.progress)

        self.setCentralWidget(central)

        self.count_label = QLabel()
        self.statusBar().addPermanentWidget(self.count_label)

    def _build_menu(self):
        file_menu = self.menuBar().addMenu("&File")

        csv_action = QAction("Export as &CSV ...", self)
        csv_action.triggered.connect(lambda: self._export("csv"))
        file_menu.addAction(csv_action)

        json_action = QAction("Export as &JSON ...", self)
        json_action.triggered.connect(lambda: self._export("json"))
        file_menu.addAction(json_action)

        file_menu.addSeparator()
        quit_action = QAction("&Quit", self)
        quit_action.setShortcut(QKeySequence.Quit)
        quit_action.triggered.connect(self.close)
        file_menu.addAction(quit_action)

        scan_menu = self.menuBar().addMenu("&Scan")
        rescan = QAction("&Scan now", self)
        rescan.setShortcut("F5")
        rescan.triggered.connect(self.start_scan)
        scan_menu.addAction(rescan)

    def _show_npcap_notice(self):
        url = startup.NPCAP_URL
        link = '<a href="' + url + '">' + url + '</a>'
        self.notice.setText(startup.npcap_notice().replace(url, link))
        self.notice.show()

    # ---------- settings ----------
    def _restore_settings(self):
        current = getattr(self.session.net.iface, "name", "")
        for adapter in list_adapters():
            label = f"{adapter.name} - {adapter.description} ({adapter.ip})"
            if adapter.is_default:
                label += "  [default]"
            self.adapter_box.addItem(label, adapter.name)
        wanted = self.settings["adapter"] or current
        index = self.adapter_box.findData(wanted)
        if index >= 0:
            self.adapter_box.setCurrentIndex(index)

        self.passes_box.setValue(self.settings["passes"])
        self.timeout_box.setValue(self.settings["timeout"])
        self.listen_box.setValue(self.settings["listen"])
        self.interval_box.setValue(self.settings["rescan_interval"])
        self.auto_box.setChecked(self.settings["auto_rescan"])
        self.interval_box.setEnabled(self.auto_box.isChecked())

    def _collect_settings(self):
        return {
            "adapter": self.adapter_box.currentData() or "",
            "passes": self.passes_box.value(),
            "timeout": self.timeout_box.value(),
            "listen": self.listen_box.value(),
            "rescan_interval": self.interval_box.value(),
            "auto_rescan": self.auto_box.isChecked(),
        }

    # ---------- scanning ----------
    def _scanning(self):
        return self.thread is not None and self.thread.isRunning()

    def _set_scanning(self, scanning):
        self.scan_button.setEnabled(not scanning)
        self.stop_button.setEnabled(scanning)
        # The session is bound to one interface, so the adapter cannot change mid-scan.
        self.adapter_box.setEnabled(not scanning)
        for widget in (self.passes_box, self.timeout_box, self.listen_box):
            widget.setEnabled(not scanning)

    @Slot()
    def start_scan(self):
        if self._scanning():
            return
        self.rescan_timer.stop()

        adapter = self.adapter_box.currentData() or None
        if adapter and adapter != getattr(self.session.net.iface, "name", None):
            # A different adapter means a different subnet, so re-detect. The DHCP
            # listener must move with it: start_dhcp_listener() stops the old one
            # first, otherwise it keeps sniffing the interface we have left and
            # records MACs from a subnet we are no longer scanning.
            try:
                self.session = startup.begin_session(iface=adapter)
            except Exception as exc:
                QMessageBox.warning(self, "Adapter", f"Could not use that adapter:\n{exc}")
                return

        self.cancel = threading.Event()
        self.worker = ScanWorker(
            self.session.net, self.session.cache, self.cancel,
            passes=self.passes_box.value(), timeout=self.timeout_box.value(),
            listen=self.listen_box.value(), use_pcap=self.session.use_pcap,
        )
        self.worker.progress.connect(self._on_progress)
        self.worker.finished.connect(self._on_finished)
        self.worker.cancelled.connect(self._on_cancelled)
        self.worker.failed.connect(self._on_failed)

        self._set_scanning(True)
        self.progress.setValue(0)
        self._update_status(f"Scanning {self.session.net.network} ...")
        self.thread = start_scan(self, self.worker)

    @Slot()
    def stop_scan(self):
        if self.cancel is not None:
            self.cancel.set()
            self.stop_button.setEnabled(False)
            self._update_status("Stopping ...")

    @Slot(str, int, int, str)
    def _on_progress(self, stage, done, total, message):
        # arp_sweep() counts passes while scan_network() counts stages, so only the
        # stage-level ticks drive the bar; otherwise it jumps backwards mid-sweep.
        # Told apart by stage name, not by `total`: the default pass count is 3,
        # which is also TOTAL_STEPS, so comparing totals confuses the two.
        if stage != STAGE_PASS:
            self.progress.setValue(done)
        if message:
            self._update_status(message)

    @Slot(list)
    def _on_finished(self, devices):
        self.model.set_devices(devices)
        self.progress.setValue(TOTAL_STEPS)
        self.last_scan = time.localtime()
        self._finish()
        new = sum(1 for d in devices if d.get("is_new"))
        extra = f", {new} new" if new else ""
        self._update_status(f"Found {len(devices)} device(s){extra}.")

    @Slot()
    def _on_cancelled(self):
        self.progress.setValue(0)
        self._finish()
        self._update_status("Scan stopped.")

    @Slot(str)
    def _on_failed(self, message):
        self.progress.setValue(0)
        self._finish()
        self._update_status("Scan failed.")
        QMessageBox.critical(self, "Scan failed", message)

    def _finish(self):
        self.thread = None
        self.worker = None
        self.cancel = None
        self._set_scanning(False)
        self._reschedule()

    def _reschedule(self):
        self.rescan_timer.stop()
        if self.auto_box.isChecked() and not self._scanning():
            self.rescan_timer.start(self.interval_box.value() * 1000)

    @Slot(bool)
    def _auto_rescan_toggled(self, enabled):
        self.interval_box.setEnabled(enabled)
        self._reschedule()

    # ---------- table ----------
    @Slot(str)
    def _filter_changed(self, text):
        self.proxy.set_filter_text(text)
        self._update_counts()

    def _update_counts(self):
        total = self.model.rowCount()
        shown = self.proxy.rowCount()
        when = time.strftime("%H:%M:%S", self.last_scan) if self.last_scan else "never"
        label = f"{shown} of {total} shown" if shown != total else f"{total} device(s)"
        self.count_label.setText(f"{label}  |  last scan: {when}")

    def _update_status(self, message):
        self.statusBar().showMessage(message)
        self._update_counts()

    # ---------- export ----------
    def _export(self, kind):
        devices = self.model.devices()
        if not devices:
            QMessageBox.information(self, "Export",
                                    "There is nothing to export yet. Run a scan first.")
            return
        suffix = ".csv" if kind == "csv" else ".json"
        caption = "CSV files (*.csv)" if kind == "csv" else "JSON files (*.json)"
        name = time.strftime("devices-%Y%m%d-%H%M%S") + suffix
        path, _ = QFileDialog.getSaveFileName(self, "Export as " + kind.upper(), name, caption)
        if not path:
            return
        try:
            if kind == "csv":
                write_csv(path, devices)
            else:
                write_json(path, devices)
        except OSError as exc:
            QMessageBox.warning(self, "Export failed", str(exc))
            return
        self._update_status(f"Exported {len(devices)} device(s) to {path}")

    # ---------- shutdown ----------
    def closeEvent(self, event):
        save_settings(self._collect_settings())
        self.rescan_timer.stop()
        # Hold a local reference: the scan can finish between the check and the
        # wait, and _finish() sets self.thread to None, so reading self.thread
        # twice can hand us None on the second read.
        thread = self.thread
        if thread is not None and thread.isRunning():
            self.stop_scan()
            # Give the scan a moment to reach its next cancel checkpoint, so the
            # capture handle is released rather than torn down underneath it.
            if not thread.wait(5000):
                log.warning("The scan thread did not stop in time")
        stop_dhcp_listener()
        super().closeEvent(event)
