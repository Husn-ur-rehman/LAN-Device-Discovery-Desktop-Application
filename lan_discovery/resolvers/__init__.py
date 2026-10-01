"""
Hostname resolvers.

Each resolver sends its queries for every target IP in one batch over a plain UDP
socket, listens for a fixed window and returns {ip: {...}}. They don't depend on
each other, so resolve_all() runs them concurrently: total time is about one
listen window instead of one timeout per device.

    mDNS     reverse PTR + DNS-SD service browsing (Apple, Linux, Chromecast, printers)
    NetBIOS  node status (Windows)
    LLMNR    unicast reverse PTR (Windows)
    DNS      reverse PTR sent straight to the gateway (routers that register DHCP names)
    SSDP     UPnP friendlyName (TVs, media boxes, NAS, smart-home)
    rDNS     OS resolver, only for whatever is still unresolved
"""
import logging

from concurrent.futures import ThreadPoolExecutor
from .common_functions import LISTEN_WINDOW, ResolverContext
from .netbios import netbios_resolve
from .llmnr import llmnr_resolve, gateway_dns_resolve, system_rdns_resolve
from .mdns import mdns_resolve
from .ssdp import ssdp_resolve


log = logging.getLogger(__name__)


# ---------- orchestration ----------

def resolve_all(ip_list, local_ip, gateway=None, window=LISTEN_WINDOW):
    """
    Run every resolver concurrently. Returns {ip: {source: info}} where source is
    one of "mdns", "netbios", "llmnr", "dns", "ssdp", "rdns".
    """
    ctx = ResolverContext(local_ip, gateway)
    jobs = {
        "mdns": lambda: mdns_resolve(ip_list, ctx, window),
        "netbios": lambda: netbios_resolve(ip_list, ctx, window),
        "llmnr": lambda: llmnr_resolve(ip_list, ctx, window),
        "dns": lambda: gateway_dns_resolve(ip_list, ctx, window),
        "ssdp": lambda: ssdp_resolve(ip_list, ctx, window),
    }
    combined = {ip: {} for ip in ip_list}

    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {source: pool.submit(job) for source, job in jobs.items()}
        for source, future in futures.items():
            try:
                found = future.result()
            except Exception:
                log.warning("%s resolver failed", source, exc_info=True)
                continue
            for ip, info in found.items():
                if ip in combined and info:
                    combined[ip][source] = info

    unresolved = [ip for ip, sources in combined.items()
                  if not any(info.get("hostname") for info in sources.values())]
    for ip, info in system_rdns_resolve(unresolved).items():
        combined[ip]["rdns"] = info

    return combined
