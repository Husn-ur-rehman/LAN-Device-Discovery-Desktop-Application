import argparse
import ctypes
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor

#network or __innit__.py
# Scapy warns at import time when Npcap is missing; main() explains that itself.
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.all import conf, ARP, Ether, srp, AsyncSniffer

from lan_discovery.resolvers import hostname_resolvers
from lan_discovery.dhcp import start_dhcp_listener, get_record_for_mac, snapshot_records, os_hint

#every module will need it
log = logging.getLogger("lan_discovery")

#cache
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_devices.json")
#network
MAX_HOSTS = 4094  # don't sweep anything bigger than a /20 unless --force-range is given

# Adapters that carry an IP but are never the LAN we want to scan.
#network
SKIP_ADAPTER_WORDS = ("virtual", "direct", "filter", "miniport", "loopback", "pseudo",
                      "tunnel", "teredo", "bluetooth", "vpn", "hyper-v", "vmware", "virtualbox")

#network
NetInfo = namedtuple("NetInfo", "iface local_ip netmask network gateway")

#privileges
def check_admin():
    """Ensure the script is running with elevated privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0

#privileges
def elevation_params():
    """Command line for the elevated copy: same script and arguments, plus where to continue from."""
    script = os.path.abspath(sys.argv[0])
    return subprocess.list2cmdline([script, *sys.argv[1:], f"--elevated={os.getcwd()}"])

#privileges
def relaunch_as_admin():
    """
    Re-run this script elevated in a new console window. Windows shows the UAC
    approval prompt; returns False if it was declined or failed.
    """
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, elevation_params(), os.getcwd(), 1)
    return rc > 32  # ShellExecute returns a value <= 32 on error (5 = UAC declined)


# ---------- Interface and subnet detection ----------
#network
def _same_dev(dev, iface):
    if not isinstance(dev, str):
        return getattr(dev, "network_name", None) == iface.network_name
    return dev in (iface.network_name, iface.name)

#network
def _iface_by_dev(dev):
    if not isinstance(dev, str):
        return dev
    for iface in conf.ifaces.values():
        if _same_dev(dev, iface):
            return iface
    return None

#network
def _usable(iface):
    ip = getattr(iface, "ip", None)
    if not ip or ip.startswith(("127.", "169.254.", "0.")):
        return False
    text = f"{iface.name} {iface.description}".lower()
    return not any(word in text for word in SKIP_ADAPTER_WORDS)

#network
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

#network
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

#network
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


# ---------- MAC helpers ----------
#mac
def is_private_mac(mac):
    """Locally administered bit set: a randomised MAC (iOS/Android/Windows private address)."""
    return bool(int(mac[:2], 16) & 0x02)

#resolvers/vendor
def vendor_for(mac):
    if is_private_mac(mac):
        return None
    try:
        vendor = conf.manufdb._get_manuf(mac)
    except Exception:
        return None
    return vendor if vendor and vendor.upper() != mac.upper() else None

#network (lowest module ) (use in arp and os_neighbour_cache)
def _in_network(ip, network):
    try:
        return ipaddress.IPv4Address(ip) in network
    except ValueError:
        return False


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

#scanner or resolver i think
def _pick_hostname(sources, dhcp, cached):
    """Most trustworthy hostname first; falls back to friendly names, then the cache."""
    candidates = [
        ("mdns", sources.get("mdns", {}).get("hostname")),
        ("netbios", sources.get("netbios", {}).get("hostname")),
        ("dhcp", (dhcp or {}).get("hostname")),
        ("llmnr", sources.get("llmnr", {}).get("hostname")),
        ("dns", sources.get("dns", {}).get("hostname")),
        ("rdns", sources.get("rdns", {}).get("hostname")),
        ("ssdp", sources.get("ssdp", {}).get("friendly")),
        ("mdns", sources.get("mdns", {}).get("friendly")),
        ("cache", (cached or {}).get("hostname")),
    ]
    for source, name in candidates:
        if name:
            return name, source
    return "Unknown", "-"

#scanner
def _details(sources, dhcp):
    parts = []
    friendly = sources.get("ssdp", {}).get("friendly") or sources.get("mdns", {}).get("friendly")
    model = sources.get("mdns", {}).get("model") or sources.get("ssdp", {}).get("model")
    for value in (friendly, model, os_hint(dhcp)):
        if value and value not in parts:
            parts.append(value)
    return parts

#scanner
def _previous_mac(device, cache):
    """A new private MAC whose hostname matches an older private MAC is probably the same device, rotated."""
    if device["mac"] in cache or not device["private_mac"] or device["hostname"] == "Unknown":
        return None
    name = device["hostname"].lower()
    for mac, rec in cache.items():
        if mac != device["mac"] and is_private_mac(mac) and (rec.get("hostname") or "").lower() == name:
            return mac
    return None

#scanner
def scan_network(net, cache, passes=3, timeout=2.0, listen=0.0, use_pcap=True):
    """
    ARP discovery, then hostname resolution for everything found. With Npcap:
    scapy sweep + passive capture. Without it (Windows): the OS's own SendARP.
    """
    print(f"\n[*] Scanning subnet: {net.network} ...")

    if use_pcap:
        known = {rec["last_ip"]: mac for mac, rec in cache.items() if rec.get("last_ip")}
        known.update(os_neighbor_cache(net.network))

        found = {}
        passive = PassiveArp(net)
        passive.start()
        try:
            found = arp_sweep(net, passes=passes, timeout=timeout, known=known)
            if listen > 0:
                print(f"[*] Listening passively for {listen:.0f}s ...")
                time.sleep(listen)
        finally:
            for ip, macs in passive.stop().items():
                for mac in macs:
                    if mac not in found.setdefault(ip, []):
                        found[ip].append(mac)
    else:
        found = sendarp_sweep(net)

    if getattr(net.iface, "mac", None):
        found[net.local_ip] = [net.iface.mac.upper()]

    print(f"[*] Resolving hostnames for {len(found)} device(s) ...")
    resolved = hostname_resolvers.resolve_all(list(found), net.local_ip, net.gateway)

    devices = []
    for ip, macs in found.items():
        mac = macs[0]
        sources = resolved.get(ip, {})
        dhcp = get_record_for_mac(mac)
        hostname, source = _pick_hostname(sources, dhcp, cache.get(mac))
        device = {
            "ip": ip,
            "mac": mac,
            "vendor": vendor_for(mac),
            "hostname": hostname,
            "source": source,
            "details": _details(sources, dhcp),
            "private_mac": is_private_mac(mac),
            "this_host": ip == net.local_ip,
            "conflict": macs[1:],
        }
        device["previous_mac"] = _previous_mac(device, cache)
        devices.append(device)

    return sorted(devices, key=lambda d: ipaddress.IPv4Address(d["ip"]))


# ---------- Known-device cache ----------
#cache
def load_cache(path=CACHE_FILE):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}

#cache
def update_cache(cache, devices):
    now = int(time.time())
    for device in devices:
        rec = cache.setdefault(device["mac"], {"first_seen": now})
        if device.get("previous_mac"):
            rec["first_seen"] = cache.get(device["previous_mac"], {}).get("first_seen", now)
            rec["previous_mac"] = device["previous_mac"]
        rec["last_ip"] = device["ip"]
        rec["last_seen"] = now
        if device["hostname"] != "Unknown" and device["source"] != "cache":
            rec["hostname"] = device["hostname"]
            rec["source"] = device["source"]

    # Keep DHCP hostnames learned for devices that weren't online during this scan.
    for mac, dhcp in snapshot_records().items():
        rec = cache.setdefault(mac, {"first_seen": now})
        if dhcp.get("hostname") and not rec.get("hostname"):
            rec["hostname"] = dhcp["hostname"]
            rec["source"] = "dhcp"
        if dhcp.get("vendor_class"):
            rec["vendor_class"] = dhcp["vendor_class"]
    return cache

#cache
def save_cache(cache, path=CACHE_FILE):
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cache, f, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        log.warning("Could not save %s", path, exc_info=True)


# ---------- Output ----------
#cli
def _cut(text, width):
    text = text or ""
    return text if len(text) < width else text[:width - 4] + "..."

#cli
def print_table(devices):
    width = 124
    print("\n" + "=" * width)
    print(f"{'IP Address':<16}{'MAC Address':<19}{'Vendor':<22}{'Hostname':<34}{'Source':<9}Details")
    print("-" * width)
    for d in devices:
        vendor = "(private MAC)" if d["private_mac"] else (d["vendor"] or "")
        notes = list(d["details"])
        if d["this_host"]:
            notes.insert(0, "this PC")
        if d["previous_mac"]:
            notes.append(f"was {d['previous_mac']}")
        if d["conflict"]:
            notes.append("IP CONFLICT: also " + ", ".join(d["conflict"]))
        print(f"{d['ip']:<16}{d['mac']:<19}{_cut(vendor, 22):<22}{_cut(d['hostname'], 34):<34}"
              f"{d['source']:<9}{'; '.join(notes)}")
    print("=" * width)
    private = sum(d["private_mac"] for d in devices)
    print(f"[*] Total active devices found: {len(devices)} ({private} with a private/randomised MAC)")

#cli
def parse_args():
    p = argparse.ArgumentParser(description="Discover devices on the local network.")
    p.add_argument("--iface", help='adapter name or description, e.g. "Wi-Fi" (default: adapter with the default route)')
    p.add_argument("--passes", type=int, default=3, help="broadcast ARP passes (default 3)")
    p.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for ARP replies per pass (default 2)")
    p.add_argument("--listen", type=float, default=0.0, help="extra seconds of passive ARP listening after the sweep")
    p.add_argument("--watch", type=float, metavar="SECONDS", help="rescan every SECONDS; DHCP keeps listening in between")
    p.add_argument("--json", metavar="FILE", help="also write results to a JSON file")
    p.add_argument("--no-cache", action="store_true", help="don't read or write known_devices.json")
    p.add_argument("--force-range", action="store_true", help=f"scan subnets larger than {MAX_HOSTS} hosts")
    p.add_argument("-v", "--verbose", action="store_true")
    # Set internally when the script relaunches itself through the UAC prompt.
    p.add_argument("--elevated", metavar="DIR", help=argparse.SUPPRESS)
    return p.parse_args()

#cli
def main():
    args = parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if not check_admin():
        if os.name == "nt" and not args.elevated:
            print("[*] Administrator rights are needed. Asking for approval ...")
            if relaunch_as_admin():
                print("[*] The scan is running in the new Administrator window.")
                return
            print("[!] Administrator approval was declined, so the scan can't run.")
            sys.exit(1)
        print("[!] Error: This script requires Administrator privileges.")
        print("[!] Please run it again as Administrator (or with sudo).")
        sys.exit(1)

    if args.elevated:
        # Elevated processes start in System32; go back to where the user ran the script.
        os.chdir(args.elevated)

    # Linux/macOS use native raw sockets; Windows needs Npcap for scapy's sweep and capture.
    use_pcap = os.name != "nt" or bool(conf.use_pcap)

    net = get_local_network(adapter=args.iface, force_range=args.force_range)
    print("=" * 60)
    print(f" Interface   : {net.iface.description or net.iface.name}")
    print(f" Local IP    : {net.local_ip}")
    print(f" Netmask     : {net.netmask}")
    print(f" Gateway     : {net.gateway or 'unknown'}")
    print(f" Target Range: {net.network}")
    print("=" * 60)

    if use_pcap:
        start_dhcp_listener(iface=net.iface)
    else:
        print("[!] Npcap is not installed: using Windows' built-in ARP instead.")
        print("    Devices and hostnames are still found, but without passive capture or DHCP")
        print("    hostnames. For the most complete results install https://npcap.com/")
        print("    (tick 'WinPcap API-compatible mode').")
    cache = {} if args.no_cache else load_cache()

    while True:
        devices = scan_network(net, cache, passes=args.passes, timeout=args.timeout,
                               listen=args.listen, use_pcap=use_pcap)
        print_table(devices)

        if not args.no_cache:
            save_cache(update_cache(cache, devices))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(devices, f, indent=2)

        if not args.watch:
            break
        print(f"\n[*] Next scan in {args.watch:.0f}s (Ctrl+C to stop)")
        time.sleep(args.watch)

# this becomes __main__.py 
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
    except Exception as e:
        log.debug("Fatal error", exc_info=True)
        print(f"[!] An error occurred: {e}")
        sys.exit(1)
    finally:
        # The elevated copy runs in its own console, which closes on exit; keep it open to read the results.
        if any(arg.startswith("--elevated") for arg in sys.argv[1:]):
            try:
                input("\nPress Enter to close this window ...")
            except (EOFError, KeyboardInterrupt):
                pass
