"""Hostname precedence, the detail notes, private-MAC linking, progress and cancelling."""
import threading

import pytest

from lan_discovery import scanner
from lan_discovery.mac import is_private_mac
from lan_discovery.scanner import (
    STAGE_PASS, TOTAL_STEPS, ScanCancelled, _details, _pick_hostname, _previous_mac,
    _sleep_cancellable, scan_network,
)


# ---------- hostname precedence ----------
def test_mdns_beats_everything_else():
    sources = {"mdns": {"hostname": "a"}, "netbios": {"hostname": "b"}, "llmnr": {"hostname": "c"}}
    assert _pick_hostname(sources, {"hostname": "d"}, {"hostname": "e"}) == ("a", "mdns")


def test_full_precedence_order():
    """mDNS -> NetBIOS -> DHCP -> LLMNR -> gateway DNS -> rDNS -> friendly -> cache."""
    order = [
        ({"mdns": {"hostname": "x"}}, None, None, "mdns"),
        ({"netbios": {"hostname": "x"}}, None, None, "netbios"),
        ({}, {"hostname": "x"}, None, "dhcp"),
        ({"llmnr": {"hostname": "x"}}, None, None, "llmnr"),
        ({"dns": {"hostname": "x"}}, None, None, "dns"),
        ({"rdns": {"hostname": "x"}}, None, None, "rdns"),
        ({"ssdp": {"friendly": "x"}}, None, None, "ssdp"),
        ({}, None, {"hostname": "x"}, "cache"),
    ]
    for sources, dhcp, cached, expected_source in order:
        name, source = _pick_hostname(sources, dhcp, cached)
        assert (name, source) == ("x", expected_source)


def test_unknown_when_nothing_answers():
    assert _pick_hostname({}, None, None) == ("Unknown", "-")


def test_empty_strings_are_not_treated_as_names():
    assert _pick_hostname({"mdns": {"hostname": ""}}, None, {"hostname": "fallback"}) == \
        ("fallback", "cache")


# ---------- details ----------
def test_details_collects_friendly_model_and_os_hint():
    sources = {"ssdp": {"friendly": "Living Room TV"}, "mdns": {"model": "MyTV-55"}}
    assert _details(sources, None) == ["Living Room TV", "MyTV-55"]


def test_details_does_not_repeat_the_same_value():
    sources = {"ssdp": {"friendly": "Same"}, "mdns": {"model": "Same"}}
    assert _details(sources, None) == ["Same"]


def test_details_is_empty_when_there_is_nothing():
    assert _details({}, None) == []


# ---------- private MAC linking ----------
def test_private_mac_detection():
    assert is_private_mac("AA:BB:CC:DD:EE:01")   # 0xAA has 0x02 set
    assert not is_private_mac("4C:1D:96:39:5E:4F")


def test_previous_mac_links_a_rotated_private_mac_by_hostname(device):
    cache = {"AA:BB:CC:DD:EE:99": {"hostname": "phone"}}
    d = device(mac="AA:BB:CC:DD:EE:02", private_mac=True, hostname="phone")
    assert _previous_mac(d, cache) == "AA:BB:CC:DD:EE:99"


def test_previous_mac_ignores_non_private_macs(device):
    cache = {"4C:1D:96:39:5E:4F": {"hostname": "phone"}}
    d = device(mac="AA:BB:CC:DD:EE:02", private_mac=True, hostname="phone")
    assert _previous_mac(d, cache) is None


def test_previous_mac_ignores_unknown_hostnames(device):
    cache = {"AA:BB:CC:DD:EE:99": {"hostname": "Unknown"}}
    d = device(mac="AA:BB:CC:DD:EE:02", private_mac=True, hostname="Unknown")
    assert _previous_mac(d, cache) is None


def test_previous_mac_is_none_for_a_mac_already_cached(device):
    cache = {"AA:BB:CC:DD:EE:02": {"hostname": "phone"}}
    d = device(mac="AA:BB:CC:DD:EE:02", private_mac=True, hostname="phone")
    assert _previous_mac(d, cache) is None


# ---------- cancelling ----------
def test_sleep_cancellable_returns_early_when_cancelled():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelled):
        _sleep_cancellable(60, cancel)


def test_sleep_cancellable_without_an_event_just_waits():
    _sleep_cancellable(0.01, None)  # must not raise


def test_scan_raises_if_cancelled_before_it_starts(net):
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(ScanCancelled):
        scan_network(net, {}, cancel=cancel)


def test_scan_prints_nothing(net, monkeypatch, capsys):
    """The reason the callback exists: a UI cannot have the scanner writing to stdout."""
    monkeypatch.setattr(scanner, "arp_sweep", lambda *a, **k: {"192.168.1.20": ["AA:BB:CC:DD:EE:02"]})
    monkeypatch.setattr(scanner, "PassiveArp", _FakePassive)
    monkeypatch.setattr(scanner, "resolve_all", lambda *a, **k: {})
    monkeypatch.setattr(scanner, "get_record_for_mac", lambda mac: None)

    scan_network(net, {}, listen=0)
    assert capsys.readouterr().out == ""


def test_scan_reports_progress_and_finishes_at_the_last_step(net, monkeypatch):
    monkeypatch.setattr(scanner, "arp_sweep", lambda *a, **k: {"192.168.1.20": ["AA:BB:CC:DD:EE:02"]})
    monkeypatch.setattr(scanner, "PassiveArp", _FakePassive)
    monkeypatch.setattr(scanner, "resolve_all", lambda *a, **k: {})
    monkeypatch.setattr(scanner, "get_record_for_mac", lambda mac: None)

    seen = []
    scan_network(net, {}, progress=lambda *a: seen.append(a))

    assert seen, "no progress was reported"
    stage, done, total, _message = seen[-1]
    assert (done, total) == (TOTAL_STEPS, TOTAL_STEPS)
    # Pass-level ticks must be tagged separately, or a single bar cannot use them.
    assert all(t == TOTAL_STEPS for s, _d, t, _m in seen if s != STAGE_PASS)


def test_scan_stops_the_passive_capture_even_when_cancelled(net, monkeypatch):
    passive = _FakePassive(net)
    monkeypatch.setattr(scanner, "PassiveArp", lambda n: passive)
    monkeypatch.setattr(scanner, "arp_sweep", lambda *a, **k: {})

    cancel = threading.Event()

    def cancel_during_listen(seconds, event):
        raise ScanCancelled()
    monkeypatch.setattr(scanner, "_sleep_cancellable", cancel_during_listen)

    with pytest.raises(ScanCancelled):
        scan_network(net, {}, listen=5, cancel=cancel)
    assert passive.stopped, "the capture handle was left open"


def test_devices_are_sorted_numerically_by_ip(net, monkeypatch):
    found = {"192.168.1.100": ["AA:BB:CC:DD:EE:03"],
             "192.168.1.9": ["AA:BB:CC:DD:EE:02"],
             "192.168.1.20": ["AA:BB:CC:DD:EE:04"]}
    monkeypatch.setattr(scanner, "arp_sweep", lambda *a, **k: dict(found))
    monkeypatch.setattr(scanner, "PassiveArp", _FakePassive)
    monkeypatch.setattr(scanner, "resolve_all", lambda *a, **k: {})
    monkeypatch.setattr(scanner, "get_record_for_mac", lambda mac: None)

    # The local IP is added to every scan, so .10 appears as well.
    ips = [d["ip"] for d in scan_network(net, {})]
    assert ips == ["192.168.1.9", "192.168.1.10", "192.168.1.20", "192.168.1.100"]


def test_a_second_mac_for_one_ip_is_reported_as_a_conflict(net, monkeypatch):
    monkeypatch.setattr(scanner, "arp_sweep",
                        lambda *a, **k: {"192.168.1.20": ["AA:BB:CC:DD:EE:02", "AA:BB:CC:DD:EE:03"]})
    monkeypatch.setattr(scanner, "PassiveArp", _FakePassive)
    monkeypatch.setattr(scanner, "resolve_all", lambda *a, **k: {})
    monkeypatch.setattr(scanner, "get_record_for_mac", lambda mac: None)

    devices = {d["ip"]: d for d in scan_network(net, {})}
    assert devices["192.168.1.20"]["conflict"] == ["AA:BB:CC:DD:EE:03"]


class _FakePassive:
    """Stands in for PassiveArp: records that it was stopped, captures nothing."""

    def __init__(self, net):
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True
        return {}
