"""
Passive DHCP listener: a background thread that watches client DHCP packets
(Discover / Request / Inform) and records what each client says about itself.

Clients only send DHCP when they join the network or renew their lease, so this
is most useful when left running (see --watch in testing_02.py). Whatever it has
learned is merged into the device list with merge_into_devices().
"""

import logging
import re
import threading
import time

from scapy.all import sniff, BOOTP, DHCP

log = logging.getLogger(__name__)

# DHCP message types sent by clients. Server replies (Offer/ACK) are ignored:
# they can echo the client's hostname while coming from the router's MAC.
CLIENT_MESSAGE_TYPES = {1, 3, 8}  # Discover, Request, Inform

# mac (upper, colon-separated) -> {"hostname", "vendor_class", "client_id",
#                                  "param_req_list", "requested_ip", "last_seen"}
dhcp_records = {}
_lock = threading.Lock()

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _text(value):
    """Decode a DHCP option value and strip control characters (it is attacker-controlled)."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    value = _CTRL.sub("", str(value)).strip()
    return value[:64] or None


def _handle_dhcp_packet(packet):
    if not packet.haslayer(DHCP) or not packet.haslayer(BOOTP):
        return
    if packet[BOOTP].op != 1:  # BOOTREQUEST only
        return

    options = {}
    for opt in packet[DHCP].options:
        if isinstance(opt, tuple) and len(opt) >= 2:
            options[opt[0]] = opt[1] if len(opt) == 2 else list(opt[1:])

    if options.get("message-type") not in CLIENT_MESSAGE_TYPES:
        return

    # chaddr is the client's own MAC, even when the packet was relayed.
    mac = ":".join(f"{b:02X}" for b in bytes(packet[BOOTP].chaddr)[:6])

    params = options.get("param_req_list")
    record = {
        "hostname": _text(options.get("hostname")),
        "vendor_class": _text(options.get("vendor_class_id")),
        "client_id": bytes(options["client_id"]).hex() if isinstance(options.get("client_id"), bytes) else None,
        "param_req_list": list(params) if isinstance(params, (list, bytes)) else None,
        "requested_ip": options.get("requested_addr"),
        "last_seen": time.time(),
    }

    with _lock:
        existing = dhcp_records.get(mac, {})
        # Keep previously learned fields if this packet omitted them.
        merged = {**existing, **{k: v for k, v in record.items() if v is not None}}
        dhcp_records[mac] = merged

    log.info("DHCP: %s -> %s (vendor: %s, requested %s)",
             mac, record["hostname"], record["vendor_class"], record["requested_ip"])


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

    def run():
        try:
            sniff(**sniff_kwargs)
        except Exception:
            log.exception("DHCP listener stopped")

    t = threading.Thread(target=run, daemon=True, name="dhcp-listener")
    t.start()
    return t


def snapshot_records():
    """Copy of every DHCP record seen so far, keyed by MAC."""
    with _lock:
        return {mac: dict(rec) for mac, rec in dhcp_records.items()}


def get_record_for_mac(mac):
    """Everything learned about a MAC via DHCP, or None if not seen yet."""
    with _lock:
        record = dhcp_records.get(mac.upper())
        return dict(record) if record else None


def get_hostname_for_mac(mac):
    """Look up a hostname captured passively via DHCP, or None if not seen yet."""
    record = get_record_for_mac(mac)
    return record.get("hostname") if record else None


def os_hint(record):
    """Rough OS guess from the DHCP vendor class (option 60)."""
    vendor = (record or {}).get("vendor_class") or ""
    lowered = vendor.lower()
    if lowered.startswith("android-dhcp"):
        return "Android " + vendor.split("-")[-1]
    if lowered.startswith("msft"):
        return "Windows"
    if lowered.startswith("dhcpcd"):
        return "Linux/Android"
    if lowered.startswith("udhcp"):
        return "Embedded Linux"
    return vendor or None


def merge_into_devices(devices):
    """
    Given the list of device dicts from the scan, fill in any missing hostnames
    using DHCP-sniffed data, and attach the DHCP record for OS hints.
    """
    with _lock:
        snapshot = {mac: dict(rec) for mac, rec in dhcp_records.items()}

    for device in devices:
        record = snapshot.get(device["mac"].upper())
        if not record:
            continue
        device["dhcp"] = record
        if device.get("hostname") in (None, "Unknown") and record.get("hostname"):
            device["hostname"] = record["hostname"]
            device["source"] = "dhcp"
    return devices
