"""
Passive DHCP listener: a background thread that watches client DHCP packets
(Discover / Request / Inform) and records what each client says about itself.

Clients only send DHCP when they join the network or renew their lease, so this
is most useful when left running (see --watch in __main__.py). Whatever it has
learned is merged into the device list with merge_into_devices().
"""

import logging
import re
import threading
import time

from scapy.all import AsyncSniffer, BOOTP, DHCP

log = logging.getLogger(__name__)

# The running listener, so it can be stopped and moved to another interface.
_sniffer = None
_sniffer_lock = threading.Lock()
_sniffer_iface = None

# Cap on how many MACs are remembered. DHCP records are keyed by MAC, and on a
# busy network with many transient clients the dict would otherwise grow for as
# long as the process runs. The oldest entries are dropped first.
MAX_RECORDS = 4096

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


def _evict_locked():
    """
    Drop the least recently seen records once MAX_RECORDS is passed. Caller holds
    _lock. Trims to 90% so eviction runs in batches rather than on every packet.
    """
    keep = int(MAX_RECORDS * 0.9)
    oldest = sorted(dhcp_records.items(), key=lambda kv: kv[1].get("last_seen", 0))
    for mac, _rec in oldest[:len(dhcp_records) - keep]:
        dhcp_records.pop(mac, None)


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
        if len(dhcp_records) > MAX_RECORDS:
            _evict_locked()

    log.info("DHCP: %s -> %s (vendor: %s, requested %s)",
             mac, record["hostname"], record["vendor_class"], record["requested_ip"])


def start_dhcp_listener(iface=None):
    """
    Start sniffing DHCP traffic in the background. Non-blocking.

    Safe to call again with a different interface: the previous listener is
    stopped first. Calling it with the interface already being watched is a
    no-op, so it cannot start two sniffers on the same adapter. Returns the
    AsyncSniffer, or None if it could not start.
    """
    global _sniffer, _sniffer_iface

    with _sniffer_lock:
        if _sniffer is not None and _sniffer_iface == iface and _sniffer.running:
            return _sniffer
        _stop_locked()

        kwargs = {
            "prn": _handle_dhcp_packet,
            "filter": "udp and (port 67 or port 68)",
            "store": False,
        }
        if iface:
            kwargs["iface"] = iface
        try:
            _sniffer = AsyncSniffer(**kwargs)
            _sniffer.start()
            _sniffer_iface = iface
        except Exception:
            log.warning("DHCP listener could not start", exc_info=True)
            _sniffer, _sniffer_iface = None, None
        return _sniffer


def _stop_locked():
    """Stop the running sniffer. Caller holds _sniffer_lock."""
    global _sniffer, _sniffer_iface
    if _sniffer is None:
        return
    try:
        if _sniffer.running:
            _sniffer.stop()
    except Exception:
        log.debug("DHCP listener did not stop cleanly", exc_info=True)
    _sniffer, _sniffer_iface = None, None


def stop_dhcp_listener():
    """
    Stop the DHCP listener, releasing its capture handle. Without this, switching
    adapters left the old listener sniffing the old interface for the life of the
    process, recording MACs from a subnet no longer being scanned.
    """
    with _sniffer_lock:
        _stop_locked()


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
