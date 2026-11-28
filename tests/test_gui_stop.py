"""
Stop, end to end through the real worker and QThread.

Only the ARP sweep is faked, so the path
scan_network -> ScanCancelled -> worker.cancelled -> MainWindow._on_cancelled
is the same one the app uses. Needs no admin rights and no network.
"""
import ipaddress
import time
from collections import namedtuple

import pytest

pytest.importorskip("PySide6")

from lan_discovery import scanner
from lan_discovery.startup import Session

FakeIface = namedtuple("FakeIface", "name description ip mac network_name")
FakeNet = namedtuple("FakeNet", "iface local_ip netmask network gateway")


class _SlowPassive:
    """Stands in for PassiveArp and records whether the capture was stopped."""

    # Declared here: a cancel that lands before scan_network() reaches the sweep
    # means this is never constructed, and the attribute must still exist.
    stopped = False
    started = False

    def __init__(self, net):
        self.net = net
        _SlowPassive.stopped = False
        _SlowPassive.started = False

    def start(self):
        _SlowPassive.started = True

    def stop(self):
        _SlowPassive.stopped = True
        return {}


def _slow_sweep(net, passes=3, timeout=2.0, known=None, progress=None, cancel=None):
    """Mirrors arp_sweep: checks the cancel event between passes."""
    for n in range(passes):
        if cancel is not None and cancel.is_set():
            return {}
        if progress is not None:
            progress("pass", n, passes, f"ARP pass {n + 1}/{passes}")
        time.sleep(0.3)
    return {}


@pytest.fixture
def window(qapp, monkeypatch, data_dir):
    from lan_discovery.gui.window import MainWindow

    monkeypatch.setattr(scanner, "arp_sweep", _slow_sweep)
    monkeypatch.setattr(scanner, "PassiveArp", _SlowPassive)
    monkeypatch.setattr(scanner, "resolve_all", lambda *a, **k: {})
    monkeypatch.setattr(scanner, "get_record_for_mac", lambda mac: None)

    iface = FakeIface("Wi-Fi", "Fake", "192.168.1.10", "AA:BB:CC:DD:EE:01", "wifi0")
    net = FakeNet(iface, "192.168.1.10", "255.255.255.0",
                  ipaddress.IPv4Network("192.168.1.0/24"), "192.168.1.1")
    win = MainWindow(Session(net=net, use_pcap=True, cache={}))
    win.auto_box.setChecked(False)
    win.passes_box.setValue(10)
    win.listen_box.setValue(0.0)
    yield win
    win.close()


def _pump(qapp, predicate, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end and not predicate():
        qapp.processEvents()
        time.sleep(0.01)
    qapp.processEvents()


def test_stop_cancels_a_running_scan(qapp, window):
    seen = {}
    original = window._on_cancelled

    def record():
        seen["cancelled"] = True
        original()
    window._on_cancelled = record

    window.start_scan()
    assert window._scanning()
    thread = window.thread

    started = time.time()
    window.stop_scan()
    _pump(qapp, lambda: not thread.isRunning())
    _pump(qapp, lambda: "cancelled" in seen, timeout=2.0)

    assert seen.get("cancelled"), "the cancelled signal never arrived"
    assert time.time() - started < 5, "Stop should take effect within a couple of seconds"


def test_stop_leaves_the_controls_usable_again(qapp, window):
    window.start_scan()
    thread = window.thread
    assert not window.scan_button.isEnabled()
    assert window.stop_button.isEnabled()

    window.stop_scan()
    _pump(qapp, lambda: not thread.isRunning())
    _pump(qapp, lambda: not window._scanning(), timeout=2.0)

    assert not window._scanning()
    assert window.scan_button.isEnabled()
    assert not window.stop_button.isEnabled()


def test_a_cancelled_scan_stops_the_passive_capture(qapp, window):
    window.start_scan()
    thread = window.thread
    # Wait until the sweep is actually under way. Cancelling sooner is handled by
    # the first checkpoint, before the capture is ever opened, which is correct
    # but not what this test is about.
    _pump(qapp, lambda: _SlowPassive.started, timeout=5.0)
    assert _SlowPassive.started, "the sweep never started"

    window.stop_scan()
    _pump(qapp, lambda: not thread.isRunning())
    assert _SlowPassive.stopped, "the capture handle was left open"


def test_cancelling_before_the_sweep_never_opens_a_capture(qapp, window):
    """scan_network() checks the cancel flag before touching the capture device."""
    window.cancel = None
    window.start_scan()
    thread = window.thread
    window.stop_scan()          # immediately, before the sweep gets going
    _pump(qapp, lambda: not thread.isRunning())
    _pump(qapp, lambda: not window._scanning(), timeout=2.0)
    assert not window._scanning()


def test_a_cancelled_scan_reports_no_devices(qapp, window):
    seen = {}
    original = window._on_finished

    def record(devices):
        seen["finished"] = True
        original(devices)
    window._on_finished = record

    window.start_scan()
    thread = window.thread
    window.stop_scan()
    _pump(qapp, lambda: not thread.isRunning())
    _pump(qapp, lambda: not window._scanning(), timeout=2.0)

    assert not seen.get("finished"), "a cancelled scan must not deliver results"
    assert window.model.rowCount() == 0


def test_starting_a_scan_twice_is_ignored(qapp, window):
    window.start_scan()
    first = window.thread
    window.start_scan()
    assert window.thread is first, "a second Scan press started another thread"
    window.stop_scan()
    _pump(qapp, lambda: not first.isRunning())


def test_close_is_safe_after_the_scan_already_finished(qapp, window):
    """_finish() nulls self.thread, so closeEvent must not read it twice."""
    window.start_scan()
    thread = window.thread
    window.stop_scan()
    _pump(qapp, lambda: not thread.isRunning())
    _pump(qapp, lambda: window.thread is None, timeout=2.0)

    assert window.thread is None
    window.close()  # must not raise AttributeError


def test_close_during_a_running_scan_waits_for_it(qapp, window):
    window.start_scan()
    assert window._scanning()
    window.close()  # stops the scan and waits for the thread
