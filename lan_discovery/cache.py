import os 
import json
import logging
import time

from .dhcp import snapshot_records

log = logging.getLogger("lan_discovery")

CACHE_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "known_devices.json")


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

