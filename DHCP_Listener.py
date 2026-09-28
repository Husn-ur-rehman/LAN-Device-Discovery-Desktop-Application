
"""
Passive DHCP listener — background thread that watches for DHCP Discover/Request
packets and extracts (mac, hostname) pairs to merge into the main device table.
 
Integrate by starting this thread once at app startup, alongside your ARP scan,
and merging dhcp_hostnames into your results whenever you refresh the device list.
"""
 
import time
import threading
from scapy.all import sniff, DHCP, Ether
 
# Shared dict: mac_address (upper, colon-separated) -> hostname
# Read this from your UI/DB layer after each scan to fill in missing hostnames.
dhcp_hostnames = {}
_lock = threading.Lock()
 
 
def _handle_dhcp_packet(packet):
    if not packet.haslayer(DHCP) or not packet.haslayer(Ether):
        return
 
    mac = packet[Ether].src.upper()
    hostname = None
    vendor_id = None
    requested_ip = None
 
    for opt in packet[DHCP].options:
        if not isinstance(opt, tuple):
            continue
        label, value = opt[0], opt[1] if len(opt) > 1 else None
        if label == "hostname" and value:
            hostname = value.decode(errors="ignore")
        elif label == "vendor_class_id" and value:
            vendor_id = value.decode(errors="ignore")
        elif label == "requested_addr":
            requested_ip = value
 
    if hostname:
        with _lock:
            dhcp_hostnames[mac] = hostname
        ts = time.strftime("[%Y-%m-%d %H:%M:%S]")
        print(f"{ts} DHCP: {mac} -> {hostname} (vendor: {vendor_id}, requested {requested_ip})")
 
 
def start_dhcp_listener(iface=None):
    """
    Start sniffing DHCP traffic in a background daemon thread.
    Call once at app startup. Non-blocking.
    """
    sniff_kwargs = {
        "prn": _handle_dhcp_packet,
        "filter": "udp and (port 67 or port 68)",
        "store": False,
    }
    if iface:
        sniff_kwargs["iface"] = iface
 
    t = threading.Thread(target=lambda: sniff(**sniff_kwargs), daemon=True)
    t.start()
    return t
 
 
def get_hostname_for_mac(mac):
    """Look up a hostname captured passively via DHCP, or None if not seen yet."""
    with _lock:
        return dhcp_hostnames.get(mac.upper())
 
 
def merge_into_devices(devices):
    """
    Given your existing list of {"ip", "mac", "hostname"} dicts from ARP scan,
    fill in any "Unknown"/None hostnames using DHCP-sniffed data where available.
    """
    with _lock:
        snapshot = dict(dhcp_hostnames)
 
    for device in devices:
        if device.get("hostname") in (None, "Unknown"):
            found = snapshot.get(device["mac"].upper())
            if found:
                device["hostname"] = found
    return devices
 
