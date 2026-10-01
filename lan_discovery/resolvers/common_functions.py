import ipaddress
import re
import socket
import time
import logging
from collections import namedtuple

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

RECV_BUF = 9000      # mDNS replies can exceed 1500 bytes; a short buffer drops them on Windows
TYPE_A, TYPE_PTR, TYPE_TXT, TYPE_SRV = 1, 12, 16, 33

LISTEN_WINDOW = 2.0  # seconds to collect replies

ResolverContext = namedtuple("ResolverContext", "local_ip gateway")

from scapy.layers.dns import DNS

log = logging.getLogger(__name__)


def clean_name(name, max_len=64):
    """Decode a name from the network and strip control characters (it is device-controlled)."""
    if name is None:
        return None
    if isinstance(name, bytes):
        name = name.decode("utf-8", errors="ignore")
    name = _CTRL.sub("", str(name)).strip().rstrip(".")
    return name[:max_len] or None


def ptr_name(ip):
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def ip_from_ptr_name(name):
    name = (clean_name(name) or "").lower()
    if not name.endswith(".in-addr.arpa"):
        return None
    parts = name[:-len(".in-addr.arpa")].split(".")
    if len(parts) != 4:
        return None
    try:
        return str(ipaddress.IPv4Address(".".join(reversed(parts))))
    except ValueError:
        return None


def is_placeholder_name(name, ip):
    """
    True for names that only restate the address, e.g. "192.0.2.5" or
    "192-0-2-5.lan". Some routers answer every PTR query like this.
    """
    if not name:
        return True
    first = name.lower().split(".")[0] if not re.fullmatch(r"[\d.]+", name) else name
    digits = re.sub(r"[^0-9]+", ".", first).strip(".")
    return digits in (ip, ".".join(reversed(ip.split("."))))


def _udp_socket(bind_ip="", port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        # Windows: stop ICMP port-unreachable replies from turning into recvfrom() errors.
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    sock.bind((bind_ip, port))
    return sock


def _listen(sock, window, handler):
    """Call handler(data, src_ip) for every datagram received within the window."""
    sock.settimeout(0.25)
    end = time.time() + window
    while time.time() < end:
        try:
            data, addr = sock.recvfrom(RECV_BUF)
        except socket.timeout:
            continue
        except OSError:
            continue
        try:
            handler(data, addr[0])
        except Exception:
            log.debug("Bad reply from %s", addr[0], exc_info=True)


def _records(pkt):
    """All resource records in a parsed DNS packet (answer + authority + additional)."""
    out = []
    for section in (pkt.an, pkt.ns, pkt.ar):
        if section:
            out.extend(section if isinstance(section, list) else [section])
    return out


def _parse_dns(data):
    try:
        pkt = DNS(data)
    except Exception:
        return None
    return pkt if pkt.qr == 1 else None


def _txt_dict(rdata):
    items = rdata if isinstance(rdata, list) else [rdata]
    out = {}
    for item in items:
        text = item.decode("utf-8", errors="ignore") if isinstance(item, bytes) else str(item)
        key, _, value = text.partition("=")
        if key:
            out[key.lower()] = clean_name(value)
    return out


def _ptr_answer(data):
    """(ip, hostname) from a unicast DNS/LLMNR reverse-lookup reply, or None."""
    pkt = _parse_dns(data)
    if pkt is None:
        return None
    for rr in _records(pkt):
        if rr.type == TYPE_PTR:
            ip = ip_from_ptr_name(rr.rrname)
            name = clean_name(rr.rdata)
            if ip and name and not is_placeholder_name(name, ip):
                return ip, name
    return None
