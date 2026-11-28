"""Adapter listing and filtering, without touching the real routing table."""
from collections import namedtuple

from lan_discovery import network
from lan_discovery.network import MAX_HOSTS, in_network, list_adapters

import ipaddress

Iface = namedtuple("Iface", "name description ip network_name")


def _ifaces(*items):
    return {i.network_name: i for i in items}


def test_in_network():
    net = ipaddress.IPv4Network("192.168.1.0/24")
    assert in_network("192.168.1.5", net)
    assert not in_network("10.0.0.5", net)


def test_in_network_rejects_rubbish():
    assert not in_network("not-an-ip", ipaddress.IPv4Network("192.168.1.0/24"))
    assert not in_network("", ipaddress.IPv4Network("192.168.1.0/24"))


def test_list_adapters_returns_usable_ones(monkeypatch):
    wifi = Iface("Wi-Fi", "Intel Wireless", "192.168.1.10", "wifi0")
    eth = Iface("Ethernet", "Realtek NIC", "10.0.0.5", "eth0")
    monkeypatch.setattr(network.conf, "ifaces", _ifaces(wifi, eth), raising=False)
    monkeypatch.setattr(network, "_iface_by_dev", lambda dev: wifi)
    monkeypatch.setattr(network.conf.route, "route", lambda dst: ("wifi0",), raising=False)

    names = [a.name for a in list_adapters()]
    assert "Wi-Fi" in names and "Ethernet" in names


def test_list_adapters_skips_virtual_adapters(monkeypatch):
    """The original bug: 'Wi-Fi Direct Virtual Adapter' also matches 'Wi-Fi'."""
    wifi = Iface("Wi-Fi", "Intel Wireless", "192.168.1.10", "wifi0")
    virtual = Iface("Wi-Fi 2", "Microsoft Wi-Fi Direct Virtual Adapter", "192.168.137.1", "virt0")
    monkeypatch.setattr(network.conf, "ifaces", _ifaces(wifi, virtual), raising=False)
    monkeypatch.setattr(network, "_iface_by_dev", lambda dev: wifi)
    monkeypatch.setattr(network.conf.route, "route", lambda dst: ("wifi0",), raising=False)

    assert [a.name for a in list_adapters()] == ["Wi-Fi"]


def test_list_adapters_skips_loopback_and_link_local(monkeypatch):
    wifi = Iface("Wi-Fi", "Intel Wireless", "192.168.1.10", "wifi0")
    loop = Iface("Loopback", "Software Loopback", "127.0.0.1", "lo0")
    link = Iface("Ethernet 2", "Realtek NIC", "169.254.3.4", "eth2")
    monkeypatch.setattr(network.conf, "ifaces", _ifaces(wifi, loop, link), raising=False)
    monkeypatch.setattr(network, "_iface_by_dev", lambda dev: wifi)
    monkeypatch.setattr(network.conf.route, "route", lambda dst: ("wifi0",), raising=False)

    assert [a.name for a in list_adapters()] == ["Wi-Fi"]


def test_the_default_route_adapter_is_flagged_and_listed_first(monkeypatch):
    eth = Iface("Ethernet", "Realtek NIC", "10.0.0.5", "eth0")
    wifi = Iface("Wi-Fi", "Intel Wireless", "192.168.1.10", "wifi0")
    monkeypatch.setattr(network.conf, "ifaces", _ifaces(eth, wifi), raising=False)
    monkeypatch.setattr(network, "_iface_by_dev", lambda dev: wifi)
    monkeypatch.setattr(network.conf.route, "route", lambda dst: ("wifi0",), raising=False)

    adapters = list_adapters()
    assert adapters[0].name == "Wi-Fi"
    assert adapters[0].is_default is True
    assert adapters[1].is_default is False


def test_list_adapters_survives_having_no_default_route(monkeypatch):
    wifi = Iface("Wi-Fi", "Intel Wireless", "192.168.1.10", "wifi0")
    monkeypatch.setattr(network.conf, "ifaces", _ifaces(wifi), raising=False)

    def boom(dst):
        raise OSError("no route")
    monkeypatch.setattr(network.conf.route, "route", boom, raising=False)

    adapters = list_adapters()
    assert [a.name for a in adapters] == ["Wi-Fi"]
    assert adapters[0].is_default is False


def test_list_adapters_falls_back_to_the_name_when_there_is_no_description(monkeypatch):
    wifi = Iface("Wi-Fi", "", "192.168.1.10", "wifi0")
    monkeypatch.setattr(network.conf, "ifaces", _ifaces(wifi), raising=False)
    monkeypatch.setattr(network, "_iface_by_dev", lambda dev: wifi)
    monkeypatch.setattr(network.conf.route, "route", lambda dst: ("wifi0",), raising=False)
    assert list_adapters()[0].description == "Wi-Fi"


def test_max_hosts_is_a_slash_20():
    assert MAX_HOSTS == 4094
