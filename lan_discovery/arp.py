import ctypes
import logging
import re
import socket
import struct
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor


logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.all import ARP, Ether, srp, AsyncSniffer

from .network import _in_network

log = logging.getLogger("lan_discovery")

# ---------- Discovery ----------
#arp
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
        if ip in ("0.0.0.0", self.net.local_ip) or not _in_network(ip, self.net.network):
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

#arp
def os_neighbor_cache(network):
    """IP -> MAC from the OS ARP cache (`arp -a`), limited to the scanned network."""
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5).stdout
    except Exception:
        return {}
    found = {}
    pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})"
    for ip, mac in re.findall(pattern, out):
        mac = mac.replace("-", ":").upper()
        if _in_network(ip, network) and mac != "FF:FF:FF:FF:FF:FF" and not mac.startswith("01:00:5E"):
            found[ip] = mac
    return found

#arp
def arp_sweep(net, passes=3, timeout=2.0, known=None):
    """
    Broadcast ARP sweep, repeated for addresses that haven't answered yet (sleeping
    phones often miss one pass), then unicast ARP to devices seen before. Wi-Fi sends
    broadcasts unacknowledged at the lowest rate, while unicast frames are retried.
    Returns {ip: [mac, ...]}; more than one MAC for an IP means a conflict.
    """
    found = {}

    def record(answered):
        for _, recv in answered:
            macs = found.setdefault(recv.psrc, [])
            mac = recv.hwsrc.upper()
            if mac not in macs:
                macs.append(mac)

    targets = [str(h) for h in net.network.hosts() if str(h) != net.local_ip]
    for n in range(passes):
        pending = [ip for ip in targets if ip not in found]
        if not pending:
            break
        log.info("ARP pass %d/%d: %d addresses", n + 1, passes, len(pending))
        answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=pending),
                          iface=net.iface, timeout=timeout, inter=0.002, verbose=False)
        record(answered)

    unicast = [Ether(dst=mac) / ARP(pdst=ip) for ip, mac in (known or {}).items()
               if ip not in found and ip != net.local_ip and _in_network(ip, net.network)]
    if unicast:
        log.info("Unicast ARP to %d previously seen device(s)", len(unicast))
        answered, _ = srp(unicast, iface=net.iface, timeout=timeout, verbose=False)
        record(answered)

    return found

#arp
def sendarp_sweep(net, workers=128):
    """
    Npcap-free discovery for Windows: iphlpapi's SendARP makes the OS send the ARP
    request and wait for the reply (with its own retries). Needs no capture driver,
    but is slower than the scapy sweep and has no passive capture.
    Returns {ip: [mac]}.
    """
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

