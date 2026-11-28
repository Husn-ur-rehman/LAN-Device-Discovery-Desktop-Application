"""The scan, run off the UI thread."""
import logging

from PySide6.QtCore import QObject, QThread, Signal

from ..cache import save_cache, update_cache
from ..scanner import ScanCancelled, scan_network

log = logging.getLogger("lan_discovery")


class ScanWorker(QObject):
    """
    Runs scan_network() in a QThread. scan_network() takes a plain callable for
    progress and a threading.Event for cancelling, so nothing Qt-specific reaches
    the scanner; this class turns those into signals the window can connect to.
    """

    progress = Signal(str, int, int, str)   # stage, done, total, message
    finished = Signal(list)                 # the devices found
    cancelled = Signal()
    failed = Signal(str)

    def __init__(self, net, cache, cancel, passes=3, timeout=2.0, listen=0.0,
                 use_pcap=True, write_cache=True):
        super().__init__()
        self.net = net
        self.cache = cache
        self.cancel = cancel
        self.passes = passes
        self.timeout = timeout
        self.listen = listen
        self.use_pcap = use_pcap
        self.write_cache = write_cache

    def run(self):
        try:
            devices = scan_network(
                self.net, self.cache,
                passes=self.passes, timeout=self.timeout, listen=self.listen,
                use_pcap=self.use_pcap,
                progress=lambda stage, done, total, message="": self.progress.emit(
                    stage, done, total, message),
                cancel=self.cancel,
            )
        except ScanCancelled:
            self.cancelled.emit()
            return
        except Exception as exc:
            log.exception("Scan failed")
            self.failed.emit(str(exc))
            return

        # Work out which devices are new before the cache is updated, otherwise
        # update_cache() adds them and nothing looks new.
        for device in devices:
            device["is_new"] = device["mac"] not in self.cache
        if self.write_cache:
            try:
                save_cache(update_cache(self.cache, devices))
            except Exception:
                log.warning("Could not update the cache", exc_info=True)
        self.finished.emit(devices)


def start_scan(parent, worker):
    """
    Put `worker` on its own QThread and start it. Returns the thread, which is
    parented to `parent` so it isn't garbage-collected mid-scan. The thread quits
    itself once the worker signals, and both are deleted afterwards.
    """
    thread = QThread(parent)
    worker.moveToThread(thread)
    thread.started.connect(worker.run)
    for signal in (worker.finished, worker.cancelled, worker.failed):
        signal.connect(thread.quit)
    thread.finished.connect(worker.deleteLater)
    thread.finished.connect(thread.deleteLater)
    thread.start()
    return thread
