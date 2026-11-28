import ipaddress
import time

from .mac import is_private_mac, vendor_for
from .arp import (STAGE_PASS, PassiveArp, arp_sweep, sendarp_sweep,
                  os_neighbor_cache)
from .dhcp import get_record_for_mac, os_hint
from .resolvers import resolve_all


class ScanCancelled(Exception):
    """Raised inside scan_network() when the cancel event is set."""


# Stage names and the step count, so a caller can show one bar across the whole scan.
TOTAL_STEPS = 3
STAGE_SWEEP = "sweep"
STAGE_LISTEN = "listen"
STAGE_RESOLVE = "resolve"

# Re-exported from arp so callers can get every stage name from one place.
__all__ = ["scan_network", "ScanCancelled", "TOTAL_STEPS", "STAGE_SWEEP",
           "STAGE_LISTEN", "STAGE_RESOLVE", "STAGE_PASS"]


def _noop_progress(stage, done, total, message=""):
    pass


def _sleep_cancellable(seconds, cancel):
    """Wait, but return as soon as the cancel event is set (and then raise)."""
    if cancel is None:
        time.sleep(seconds)
        return
    if cancel.wait(seconds):
        raise ScanCancelled()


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

def _details(sources, dhcp):
    parts = []
    friendly = sources.get("ssdp", {}).get("friendly") or sources.get("mdns", {}).get("friendly")
    model = sources.get("mdns", {}).get("model") or sources.get("ssdp", {}).get("model")
    for value in (friendly, model, os_hint(dhcp)):
        if value and value not in parts:
            parts.append(value)
    return parts

def _previous_mac(device, cache):
    """A new private MAC whose hostname matches an older private MAC is probably the same device, rotated."""
    if device["mac"] in cache or not device["private_mac"] or device["hostname"] == "Unknown":
        return None
    name = device["hostname"].lower()
    for mac, rec in cache.items():
        if mac != device["mac"] and is_private_mac(mac) and (rec.get("hostname") or "").lower() == name:
            return mac
    return None

def scan_network(net, cache, passes=3, timeout=2.0, listen=0.0, use_pcap=True,
                 progress=None, cancel=None):
    """
    ARP discovery, then hostname resolution for everything found. With Npcap:
    scapy sweep + passive capture. Without it (Windows): the OS's own SendARP.

    Prints nothing, so it is safe to call from a UI thread. Pass
    `progress(stage, done, total, message)` to follow along. `cancel` is a
    threading.Event; when it is set the scan raises ScanCancelled at the next
    checkpoint (between ARP passes, during the listen window, and before hostname
    resolution), after stopping the passive capture.
    """
    progress = progress or _noop_progress
    step = 0

    def check_cancel():
        if cancel is not None and cancel.is_set():
            raise ScanCancelled()

    check_cancel()
    progress(STAGE_SWEEP, step, TOTAL_STEPS, f"Scanning subnet {net.network} ...")

    if use_pcap:
        known = {rec["last_ip"]: mac for mac, rec in cache.items() if rec.get("last_ip")}
        known.update(os_neighbor_cache(net.network))

        found = {}
        passive = PassiveArp(net)
        passive.start()
        try:
            found = arp_sweep(net, passes=passes, timeout=timeout, known=known,
                              progress=progress, cancel=cancel)
            step = 1
            if listen > 0:
                progress(STAGE_LISTEN, step, TOTAL_STEPS,
                         f"Listening passively for {listen:.0f}s ...")
                _sleep_cancellable(listen, cancel)
        finally:
            # Always stop the sniffer, cancel included, so the capture handle is freed.
            for ip, macs in passive.stop().items():
                for mac in macs:
                    if mac not in found.setdefault(ip, []):
                        found[ip].append(mac)
    else:
        found = sendarp_sweep(net)
        step = 1

    if getattr(net.iface, "mac", None):
        found[net.local_ip] = [net.iface.mac.upper()]

    check_cancel()
    progress(STAGE_RESOLVE, TOTAL_STEPS - 1, TOTAL_STEPS,
             f"Resolving hostnames for {len(found)} device(s) ...")
    resolved = resolve_all(list(found), net.local_ip, net.gateway)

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

    progress(STAGE_RESOLVE, TOTAL_STEPS, TOTAL_STEPS, f"Found {len(devices)} device(s).")
    return sorted(devices, key=lambda d: ipaddress.IPv4Address(d["ip"]))
