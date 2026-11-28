"""The neighbour-cache parser, across the formats each OS prints."""
import ipaddress

import pytest

from lan_discovery.arp import _parse_neighbors, os_neighbor_cache

WINDOWS = """
Interface: 192.168.1.10 --- 0xf
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic
  192.168.1.50          11-22-33-44-55-66     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
"""

LINUX = """
? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
? (192.168.1.77) at 11:22:33:44:55:66 [ether] on wlan0
? (192.168.1.99) at <incomplete> on eth0
"""

MACOS = "? (192.168.1.5) at a:b:c:1:2:3 on en0 ifscope [ethernet]\n"

IP_NEIGH = (
    "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
    "192.168.1.88 dev eth0 lladdr de:ad:be:ef:00:01 STALE\n"
    "192.168.1.90 dev eth0 FAILED\n"
)


def test_parses_windows_format():
    assert _parse_neighbors(WINDOWS) == {
        "192.168.1.1": "AA:BB:CC:DD:EE:FF",
        "192.168.1.50": "11:22:33:44:55:66",
        "192.168.1.255": "FF:FF:FF:FF:FF:FF",
        "224.0.0.22": "01:00:5E:00:00:16",
    }


def test_parses_linux_format():
    """The format that used to return nothing: parenthesised IP, then 'at'."""
    assert _parse_neighbors(LINUX) == {
        "192.168.1.1": "AA:BB:CC:DD:EE:FF",
        "192.168.1.77": "11:22:33:44:55:66",
    }


def test_incomplete_entries_are_skipped():
    assert "192.168.1.99" not in _parse_neighbors(LINUX)
    assert "192.168.1.90" not in _parse_neighbors(IP_NEIGH)


def test_pads_single_digit_octets_macos():
    """macOS prints a:b:c:1:2:3, which must become a full 6-octet MAC."""
    assert _parse_neighbors(MACOS) == {"192.168.1.5": "0A:0B:0C:01:02:03"}


def test_parses_ip_neigh_format():
    assert _parse_neighbors(IP_NEIGH) == {
        "192.168.1.1": "AA:BB:CC:DD:EE:FF",
        "192.168.1.88": "DE:AD:BE:EF:00:01",
    }


def test_first_entry_wins_for_duplicate_ip():
    text = MACOS + "? (192.168.1.5) at ff:ee:dd:cc:bb:aa on en1\n"
    assert _parse_neighbors(text)["192.168.1.5"] == "0A:0B:0C:01:02:03"


def test_empty_input():
    assert _parse_neighbors("") == {}


@pytest.mark.parametrize("text", [WINDOWS, LINUX, IP_NEIGH])
def test_os_neighbor_cache_filters_broadcast_multicast_and_foreign(text, monkeypatch):
    monkeypatch.setattr("lan_discovery.arp._run", lambda cmd: text)
    monkeypatch.setattr("lan_discovery.arp.os", type("os", (), {"name": "nt"}))
    found = os_neighbor_cache(ipaddress.IPv4Network("192.168.1.0/24"))
    assert "FF:FF:FF:FF:FF:FF" not in found.values()
    assert not any(mac.startswith("01:00:5E") for mac in found.values())
    assert all(ipaddress.IPv4Address(ip) in ipaddress.IPv4Network("192.168.1.0/24")
               for ip in found)


def test_os_neighbor_cache_survives_missing_commands(monkeypatch):
    """A machine with neither arp nor ip must give an empty result, not raise."""
    monkeypatch.setattr("lan_discovery.arp._run", lambda cmd: "")
    assert os_neighbor_cache(ipaddress.IPv4Network("192.168.1.0/24")) == {}
