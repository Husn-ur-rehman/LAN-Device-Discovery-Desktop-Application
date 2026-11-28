import ctypes
import logging
import os
import re
import socket
import struct
import subprocess
import threading

from concurrent.futures import ThreadPoolExecutor
from scapy.all import ARP, Ether, srp, AsyncSniffer
from .network import in_network

log = logging.getLogger("lan_discovery")

# Progress stage for a single ARP pass. Distinct from the whole-scan stages in
# scanner.py, because a caller showing one bar must not let passes move it.
STAGE_PASS = "pass"

# ---------- Discovery ----------
class PassiveArp:
    """Records every ARP packet seen while scanning. Catches devices that miss the sweep but talk anyway."""

    def __init__(self, net):
        self.net = net
        self.seen = {}
        self.lock = threading.Lock()
        self.sniffer = None

    def _handle(self, pkt):
        if ARP not in pkt:
            return
        ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc.upper()
        if ip in ("0.0.0.0", self.net.local_ip) or not in_network(ip, self.net.network):
            return
        with self.lock:
            macs = self.seen.setdefault(ip, [])
            if mac not in macs:
                macs.append(mac)

    def start(self):
        try:
            self.sniffer = AsyncSniffer(iface=self.net.iface, filter="arp", prn=self._handle, store=False)
            self.sniffer.start()
        except Exception:
            log.warning("Passive ARP capture unavailable", exc_info=True)
            self.sniffer = None

    def stop(self):
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass
        with self.lock:
            return {ip: list(macs) for ip, macs in self.seen.items()}


# Windows:      192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic
# Linux/macOS:  ? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether] on eth0
# `ip neigh`:   192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
# An IP, then a MAC in the same entry, with only brackets or filler words between.
_NEIGHBOR_RE = re.compile(
    r"\(?(\d{1,3}(?:\.\d{1,3}){3})\)?"
    r"(?:\s+(?:at|dev\s+\S+\s+lladdr))?\s+"
    r"([0-9a-fA-F]{1,2}(?:[-:][0-9a-fA-F]{1,2}){5})"
)


def _parse_neighbors(out):
    """{ip: MAC} from neighbour-cache output in the Windows, BSD/macOS or `ip neigh` format."""
    found = {}
    for ip, mac in _NEIGHBOR_RE.findall(out):
        # macOS prints single-digit octets (a:b:c:1:2:3), so pad each one.
        mac = ":".join(part.rjust(2, "0") for part in mac.replace("-", ":").split(":")).upper()
        found.setdefault(ip, mac)
    return found


def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout or ""
    except Exception:
        log.debug("%s unavailable", " ".join(cmd), exc_info=True)
        return ""


def os_neighbor_cache(network):
    """IP -> MAC from the OS neighbour cache, limited to the scanned network."""
    out = _run(["arp", "-a"])
    if os.name != "nt":
        # net-tools is optional on modern Linux, so `arp` may be missing; `ip neigh`
        # also lists entries `arp -a` leaves out. Merge whatever is available.
        out = out + "\n" + _run(["ip", "neigh", "show"])

    found = {}
    for ip, mac in _parse_neighbors(out).items():
        if in_network(ip, network) and mac != "FF:FF:FF:FF:FF:FF" and not mac.startswith("01:00:5E"):
            found[ip] = mac
    return found


def arp_sweep(net, passes=3, timeout=2.0, known=None, progress=None, cancel=None):
    """
    Broadcast ARP sweep, repeated for addresses that haven't answered yet (sleeping
    phones often miss one pass), then unicast ARP to devices seen before. Wi-Fi sends
    broadcasts unacknowledged at the lowest rate, while unicast frames are retried.
    Returns {ip: [mac, ...]}; more than one MAC for an IP means a conflict.

    `progress(stage, done, total, message)` is called once per pass. `cancel` is a
    threading.Event checked between passes; when it is set the devices found so far
    are returned rather than raising, so the caller can still stop the capture.
    """
    found = {}

    def record(answered):
        for _, recv in answered:
            macs = found.setdefault(recv.psrc, [])
            mac = recv.hwsrc.upper()
            if mac not in macs:
                macs.append(mac)

    def cancelled():
        return cancel is not None and cancel.is_set()

    targets = [str(h) for h in net.network.hosts() if str(h) != net.local_ip]
    for n in range(passes):
        if cancelled():
            return found
        pending = [ip for ip in targets if ip not in found]
        if not pending:
            break
        log.info("ARP pass %d/%d: %d addresses", n + 1, passes, len(pending))
        if progress is not None:
            progress(STAGE_PASS, n, passes, f"ARP pass {n + 1}/{passes}: {len(pending)} addresses")
        answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=pending),
                          iface=net.iface, timeout=timeout, inter=0.002, verbose=False)
        record(answered)

    if cancelled():
        return found

    unicast = [Ether(dst=mac) / ARP(pdst=ip) for ip, mac in (known or {}).items()
               if ip not in found and ip != net.local_ip and in_network(ip, net.network)]
    if unicast:
        log.info("Unicast ARP to %d previously seen device(s)", len(unicast))
        if progress is not None:
            progress(STAGE_PASS, passes, passes, f"Unicast ARP to {len(unicast)} known device(s)")
        answered, _ = srp(unicast, iface=net.iface, timeout=timeout, verbose=False)
        record(answered)

    return found

def sendarp_sweep(net, workers=128):
    """
    Npcap-free discovery for Windows: iphlpapi's SendARP makes the OS send the ARP
    request and wait for the reply (with its own retries). Needs no capture driver,
    but is slower than the scapy sweep and has no passive capture.
    Returns {ip: [mac]}.

    Windows only. Callers reach it via `use_pcap` being False, which cannot
    happen elsewhere, but the guard is here so the precondition belongs to the
    function rather than to whoever calls it.
    """
    if os.name != "nt":
        raise RuntimeError(
            "sendarp_sweep() needs Windows' iphlpapi; on this platform scapy uses "
            "native raw sockets, so arp_sweep() applies instead.")

    send_arp = ctypes.windll.iphlpapi.SendARP
    send_arp.argtypes = [ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    send_arp.restype = ctypes.c_ulong

    def as_ipaddr(ip):
        return struct.unpack("I", socket.inet_aton(ip))[0]  # IPAddr: network byte order in a ULONG

    src = as_ipaddr(net.local_ip)

    def probe(ip):
        mac_buf = (ctypes.c_ubyte * 8)()
        length = ctypes.c_ulong(6)
        if send_arp(as_ipaddr(ip), src, mac_buf, ctypes.byref(length)) != 0 or length.value != 6:
            return None
        mac = ":".join(f"{b:02X}" for b in mac_buf[:6])
        return None if mac == "00:00:00:00:00:00" else (ip, mac)

    targets = [str(h) for h in net.network.hosts() if str(h) != net.local_ip]
    log.info("SendARP sweep: %d addresses, %d at a time", len(targets), workers)
    with ThreadPoolExecutor(max_workers=min(workers, len(targets))) as pool:
        replies = [r for r in pool.map(probe, targets) if r]
    return {ip: [mac] for ip, mac in replies}
