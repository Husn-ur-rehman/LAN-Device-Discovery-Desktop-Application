import ipaddress
import logging
import socket
import struct

from collections import namedtuple
from scapy.all import conf

log = logging.getLogger("lan_discovery")

MAX_HOSTS = 4094  # don't sweep anything bigger than a /20 unless --force-range is given

# Adapters that carry an IP but are never the LAN we want to scan.
SKIP_ADAPTER_WORDS = ("virtual", "direct", "filter", "miniport", "loopback", "pseudo",
                      "tunnel", "teredo", "bluetooth", "vpn", "hyper-v", "vmware", "virtualbox")

NetInfo = namedtuple("NetInfo", "iface local_ip netmask network gateway")
Adapter = namedtuple("Adapter", "name description ip is_default")


# ---------- Interface and subnet detection ----------
def _same_dev(dev, iface):
    if not isinstance(dev, str):
        return getattr(dev, "network_name", None) == iface.network_name
    return dev in (iface.network_name, iface.name)


def _iface_by_dev(dev):
    if not isinstance(dev, str):
        return dev
    for iface in conf.ifaces.values():
        if _same_dev(dev, iface):
            return iface
    return None


def _usable(iface):
    ip = getattr(iface, "ip", None)
    if not ip or ip.startswith(("127.", "169.254.", "0.")):
        return False
    text = f"{iface.name} {iface.description}".lower()
    return not any(word in text for word in SKIP_ADAPTER_WORDS)


def list_adapters():
    """
    The adapters worth offering in a picker: (name, description, ip, is_default).
    Same filtering select_interface() applies, so anything listed here can be
    passed back as its `adapter` argument. The default-route adapter comes first.
    """
    try:
        route_iface = _iface_by_dev(conf.route.route("8.8.8.8")[0])
    except Exception:
        log.debug("No default route", exc_info=True)
        route_iface = None
    default_name = getattr(route_iface, "network_name", None)

    adapters = []
    for iface in conf.ifaces.values():
        if not _usable(iface):
            continue
        adapters.append(Adapter(
            name=iface.name,
            description=iface.description or iface.name,
            ip=iface.ip,
            is_default=default_name is not None and iface.network_name == default_name,
        ))
    # Default route first, then by name, so the list is stable between runs.
    return sorted(adapters, key=lambda a: (not a.is_default, a.name.lower()))


def select_interface(adapter=None):
    """
    The adapter carrying the default route, or the usable adapter whose name or
    description matches `adapter`. Virtual adapters such as "Microsoft Wi-Fi Direct
    Virtual Adapter" are skipped: they also contain "Wi-Fi" and are often listed first.
    """
    route_dev = conf.route.route("8.8.8.8")[0]
    route_iface = _iface_by_dev(route_dev)

    if not adapter:
        if route_iface is not None and getattr(route_iface, "ip", None):
            return route_iface
        candidates = [i for i in conf.ifaces.values() if _usable(i)]
        if not candidates:
            raise RuntimeError("No usable network adapter found.")
        return candidates[0]

    wanted = adapter.lower()
    candidates = [i for i in conf.ifaces.values() if _usable(i)]
    matches = ([i for i in candidates if i.name.lower() == wanted] or
               [i for i in candidates if wanted in i.name.lower() or wanted in (i.description or "").lower()])
    if not matches:
        available = ", ".join(f"{i.name} ({i.description})" for i in candidates) or "none"
        raise RuntimeError(f"No usable adapter matches {adapter!r}. Available: {available}")

    for iface in matches:
        if route_iface is not None and iface.network_name == route_iface.network_name:
            return iface
    return matches[0]


def _subnet_for(iface):
    """(netmask, gateway) for the adapter, from the routing table."""
    ip = iface.ip
    ip_int = int(ipaddress.IPv4Address(ip))
    best_mask = None
    gateway = None

    for net, mask, gw, dev, addr, _metric in conf.route.routes:
        if addr != ip or not _same_dev(dev, iface):
            continue
        if mask == 0:
            if gw and gw != "0.0.0.0":
                gateway = gw
            continue
        # Skip host (/32) routes, and anything not containing our IP (e.g. 224.0.0.0/4).
        if mask == 0xFFFFFFFF or (ip_int & mask) != net:
            continue
        if best_mask is None or mask > best_mask:
            best_mask = mask

    if best_mask is None:
        log.warning("Could not find a subnet route for %s, assuming /24", ip)
        best_mask = 0xFFFFFF00
    return socket.inet_ntoa(struct.pack("!I", best_mask)), gateway


def get_local_network(adapter=None, force_range=False):
    """Detect the interface, local IP, netmask, gateway and the subnet to scan."""
    iface = select_interface(adapter)
    conf.iface = iface
    local_ip = iface.ip
    netmask, gateway = _subnet_for(iface)
    network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)

    if network.num_addresses - 2 > MAX_HOSTS and not force_range:
        log.warning("%s has %d addresses; scanning only the local /24 (use --force-range to scan all)",
                    network, network.num_addresses)
        network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)

    return NetInfo(iface, local_ip, netmask, network, gateway)


#(use in arp and os_neighbour_cache)
def in_network(ip, network):
    try:
        return ipaddress.IPv4Address(ip) in network
    except ValueError:
        return False

