"""Shared fixtures. Nothing here needs admin rights or touches the network."""
import ipaddress
import sys
from collections import namedtuple

import pytest

FakeIface = namedtuple("FakeIface", "name description ip mac network_name")


@pytest.fixture
def iface():
    return FakeIface("Wi-Fi", "Fake Wireless Adapter", "192.168.1.10",
                     "AA:BB:CC:DD:EE:01", "wifi0")


@pytest.fixture
def net(iface):
    """A NetInfo-shaped object for a /24, built without touching scapy's routes."""
    from lan_discovery.network import NetInfo
    return NetInfo(iface=iface, local_ip="192.168.1.10", netmask="255.255.255.0",
                   network=ipaddress.IPv4Network("192.168.1.0/24"), gateway="192.168.1.1")


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    """Point the per-user data folder at a temporary directory."""
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    return tmp_path


@pytest.fixture
def device():
    def make(**overrides):
        base = {
            "ip": "192.168.1.20", "mac": "AA:BB:CC:DD:EE:02", "vendor": "Acme",
            "hostname": "host-a", "source": "mdns", "details": [],
            "private_mac": False, "this_host": False, "conflict": [],
            "previous_mac": None,
        }
        base.update(overrides)
        return base
    return make


@pytest.fixture(scope="session")
def qapp():
    """One QApplication for the GUI tests, offscreen so no window appears."""
    pytest.importorskip("PySide6")
    import os
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance() or QApplication(sys.argv[:1])
    return app
