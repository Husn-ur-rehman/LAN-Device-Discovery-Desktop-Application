import urllib.request
import socket
import xml.etree.ElementTree as ET

from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse
from .common_functions import clean_name, _udp_socket, _listen, LISTEN_WINDOW

SSDP_ADDR = ("239.255.255.250", 1900)


# ---------- SSDP / UPnP ----------

SSDP_SEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\n'
    "MX: 2\r\n"
    "ST: ssdp:all\r\n\r\n"
).encode()


def _fetch_upnp_description(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            root = ET.fromstring(resp.read(65536))
    except Exception:
        return None
    info = {}
    wanted = {"friendlyName": "friendly", "modelName": "model", "manufacturer": "manufacturer"}
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag in wanted and wanted[tag] not in info and elem.text:
            info[wanted[tag]] = clean_name(elem.text)
    return info or None


def ssdp_resolve(ip_list, ctx, window=LISTEN_WINDOW):
    ip_set = set(ip_list)
    locations = {}
    sock = _udp_socket(ctx.local_ip)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ctx.local_ip))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        for _ in range(2):
            sock.sendto(SSDP_SEARCH, SSDP_ADDR)

        def handle(data, src_ip):
            if src_ip not in ip_set or src_ip in locations:
                return
            for line in data.decode("utf-8", errors="ignore").split("\r\n"):
                key, _, value = line.partition(":")
                if key.strip().lower() == "location":
                    url = value.strip()
                    parsed = urlparse(url)
                    # Only fetch descriptions served by the device that answered.
                    if parsed.scheme == "http" and parsed.hostname == src_ip:
                        locations[src_ip] = url

        _listen(sock, window, handle)
    finally:
        sock.close()

    results = {}
    if locations:
        with ThreadPoolExecutor(max_workers=16) as pool:
            for ip, info in zip(locations, pool.map(_fetch_upnp_description, locations.values())):
                if info:
                    results[ip] = info
    return results
