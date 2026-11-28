"""
Regression tests for the issues raised in BUG_REPORT.md.

Numbers refer to that report. Cases for claims that did not hold up are kept
too, pinning the current correct behaviour so the "fix" is not applied later.
"""
import socket
import threading

import pytest

from scapy.layers.dns import DNS, DNSQR, DNSRR

from lan_discovery import arp, dhcp
from lan_discovery.cli import _cut
from lan_discovery.resolvers.common_functions import _records


# ---------------- #4: _records() must return EVERY record ----------------
# The report claimed pkt.an is a scapy linked list, so only the first record is
# read, and proposed walking .payload. On scapy >= 2.6 pkt.an is a list subclass
# and the current code is correct; the proposed walk returns one record instead
# of three. These tests fail if that change is ever made.

def _reply_with(answers=1, additional=0):
    return DNS(
        id=1, qr=1, qd=[DNSQR(qname="5.1.168.192.in-addr.arpa", qtype=12)],
        an=[DNSRR(rrname="5.1.168.192.in-addr.arpa", type=12, rdata=f"host{i}.local")
            for i in range(answers)],
        ar=[DNSRR(rrname=f"extra{i}.local", type=1, rdata="192.168.1.5")
            for i in range(additional)],
    )


def test_records_returns_all_answer_records():
    pkt = DNS(bytes(_reply_with(answers=3)))
    assert len(_records(pkt)) == 3


def test_records_spans_answer_and_additional_sections():
    pkt = DNS(bytes(_reply_with(answers=3, additional=2)))
    assert len(_records(pkt)) == 5


def test_records_handles_a_single_record():
    pkt = DNS(bytes(_reply_with(answers=1)))
    assert len(_records(pkt)) == 1


def test_records_handles_an_empty_reply():
    pkt = DNS(bytes(DNS(id=1, qr=1, qd=[DNSQR(qname="a.local", qtype=12)])))
    assert _records(pkt) == []


def test_scapy_answer_section_is_a_list_on_this_version():
    """Documents the assumption _records() relies on; pyproject requires scapy>=2.6."""
    pkt = DNS(bytes(_reply_with(answers=2)))
    assert isinstance(pkt.an, list)


# ---------------- #8: _cut must produce exactly `width` characters ----------------
def test_cut_leaves_text_shorter_than_the_width_alone():
    assert _cut("abc", 10) == "abc"


def test_cut_keeps_text_of_exactly_the_width():
    assert _cut("abcdefghij", 10) == "abcdefghij"


def test_cut_truncates_to_exactly_the_width():
    """width - 4 plus a 3-character ellipsis left the result one short."""
    result = _cut("abcdefghijk", 10)
    assert len(result) == 10
    assert result.endswith("...")


def test_cut_handles_none_and_empty():
    assert _cut(None, 10) == ""
    assert _cut("", 10) == ""


# ---------------- #2: sendarp_sweep states its own platform requirement ----------------
def test_sendarp_sweep_refuses_to_run_off_windows(monkeypatch, net):
    monkeypatch.setattr(arp.os, "name", "posix")
    with pytest.raises(RuntimeError, match="iphlpapi"):
        arp.sendarp_sweep(net)


# ---------------- #3: the DHCP listener can be stopped and moved ----------------
class _FakeSniffer:
    instances = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.running = False
        self.stopped = False
        _FakeSniffer.instances.append(self)

    def start(self):
        self.running = True

    def stop(self):
        self.running = False
        self.stopped = True


@pytest.fixture
def fake_sniffer(monkeypatch):
    _FakeSniffer.instances = []
    monkeypatch.setattr(dhcp, "AsyncSniffer", _FakeSniffer)
    monkeypatch.setattr(dhcp, "_sniffer", None)
    monkeypatch.setattr(dhcp, "_sniffer_iface", None)
    yield _FakeSniffer
    dhcp._sniffer, dhcp._sniffer_iface = None, None


def test_starting_the_listener_runs_a_sniffer(fake_sniffer):
    sniffer = dhcp.start_dhcp_listener(iface="Wi-Fi")
    assert sniffer.running
    assert sniffer.kwargs["iface"] == "Wi-Fi"


def test_stopping_the_listener_stops_the_sniffer(fake_sniffer):
    sniffer = dhcp.start_dhcp_listener(iface="Wi-Fi")
    dhcp.stop_dhcp_listener()
    assert sniffer.stopped
    assert dhcp._sniffer is None


def test_starting_twice_on_one_interface_does_not_stack_sniffers(fake_sniffer):
    first = dhcp.start_dhcp_listener(iface="Wi-Fi")
    second = dhcp.start_dhcp_listener(iface="Wi-Fi")
    assert first is second
    assert len(fake_sniffer.instances) == 1


def test_switching_interface_stops_the_old_sniffer(fake_sniffer):
    """The real bug: the old listener kept sniffing the interface we had left."""
    old = dhcp.start_dhcp_listener(iface="Wi-Fi")
    new = dhcp.start_dhcp_listener(iface="Ethernet")
    assert old.stopped
    assert new.running
    assert new.kwargs["iface"] == "Ethernet"
    assert old is not new


def test_stopping_when_nothing_runs_is_harmless(fake_sniffer):
    dhcp.stop_dhcp_listener()
    dhcp.stop_dhcp_listener()


def test_a_sniffer_that_cannot_start_is_reported_not_raised(monkeypatch):
    def boom(**kwargs):
        raise OSError("no capture device")
    monkeypatch.setattr(dhcp, "AsyncSniffer", boom)
    monkeypatch.setattr(dhcp, "_sniffer", None)
    assert dhcp.start_dhcp_listener(iface="Wi-Fi") is None


# ---------------- #12: the DHCP record store is bounded ----------------
def test_records_are_evicted_oldest_first(monkeypatch):
    monkeypatch.setattr(dhcp, "MAX_RECORDS", 100)
    dhcp.dhcp_records.clear()
    for i in range(120):
        dhcp.dhcp_records[f"AA:BB:CC:00:00:{i:02X}"] = {"last_seen": i}
    with dhcp._lock:
        dhcp._evict_locked()
    assert len(dhcp.dhcp_records) <= 100
    # The low last_seen values are the ones that went.
    assert min(r["last_seen"] for r in dhcp.dhcp_records.values()) > 0
    dhcp.dhcp_records.clear()


# ---------------- #6: concurrent writes to the rdns result dict ----------------
def test_system_rdns_resolve_copies_results_safely(monkeypatch):
    """
    The deadline uses shutdown(wait=False), so late lookups still write while the
    result is copied. With many IPs this must not raise "dictionary changed size".
    """
    from lan_discovery.resolvers import llmnr

    def slow_gethostbyaddr(ip):
        return (f"host-{ip.rsplit('.', 1)[-1]}", [], [ip])

    monkeypatch.setattr(llmnr.socket, "gethostbyaddr", slow_gethostbyaddr)
    ips = [f"192.168.1.{i}" for i in range(1, 60)]
    out = llmnr.system_rdns_resolve(ips, timeout=1.0)
    assert isinstance(out, dict)
    assert all("hostname" in v for v in out.values())


def test_system_rdns_resolve_with_no_ips():
    from lan_discovery.resolvers import llmnr
    assert llmnr.system_rdns_resolve([]) == {}


# ---------------- #5: the mDNS fallback must not leak the first socket ----------------
def test_mdns_socket_fallback_closes_the_abandoned_socket(monkeypatch):
    """bind() can succeed and IP_ADD_MEMBERSHIP still fail; the first fd leaked."""
    from lan_discovery.resolvers import mdns

    closed = []
    real_socket = socket.socket

    class Tracked:
        def __init__(self, *a, **k):
            self._sock = real_socket(*a, **k)
            self.opts = 0

        def setsockopt(self, level, option, value):
            self.opts += 1
            if option == socket.IP_ADD_MEMBERSHIP:
                raise OSError("group join refused")

        def bind(self, addr):
            pass

        def close(self):
            closed.append(self)
            self._sock.close()

    monkeypatch.setattr(mdns.socket, "socket", Tracked)
    monkeypatch.setattr(mdns, "_udp_socket", lambda ip: _Dummy())

    mdns._open_mdns_socket("192.168.1.10")
    assert len(closed) == 1, "the half-configured socket was not closed"


class _Dummy:
    def setsockopt(self, *a):
        pass

    def close(self):
        pass


# ---------------- #11: the filter is substring matching, by design ----------------
def test_filter_substring_behaviour_is_intentional(qapp):
    """
    The report flagged that "192.168.1.9" also matches ".90". That is wanted for a
    general text filter; this test documents it so the behaviour is deliberate
    rather than accidental, and the gap the report noted in the old test is closed.
    """
    from lan_discovery.gui.model import DeviceFilter, DeviceModel

    rows = [
        {"ip": "192.168.1.9", "mac": "AA:BB:CC:DD:EE:01", "vendor": "", "hostname": "a",
         "source": "-", "details": [], "private_mac": False, "this_host": False,
         "conflict": [], "previous_mac": None},
        {"ip": "192.168.1.90", "mac": "AA:BB:CC:DD:EE:02", "vendor": "", "hostname": "b",
         "source": "-", "details": [], "private_mac": False, "this_host": False,
         "conflict": [], "previous_mac": None},
    ]
    model = DeviceModel()
    model.set_devices(rows)
    proxy = DeviceFilter()
    proxy.setSourceModel(model)

    proxy.set_filter_text("192.168.1.9")
    assert proxy.rowCount() == 2      # substring: matches .9 and .90
    proxy.set_filter_text("192.168.1.90")
    assert proxy.rowCount() == 1      # the longer string still narrows to one
