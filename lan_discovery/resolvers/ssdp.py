import urllib.request
import socket
import xml.etree.ElementTree as ET

from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlparse
from .common_functions import clean_name, _udp_socket, _listen, LISTEN_WINDOW

SSDP_ADDR = ("239.255.255.250", 1900)

# Overall budget for fetching every UPnP description, in seconds.
FETCH_DEADLINE = 6.0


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
        # Each fetch has its own 2s timeout, but that is per socket operation and
        # applies to each of up to 16 concurrent batches. Add a deadline for the
        # whole set so a handful of slow UPnP servers cannot hold up the scan
        # long after the other resolvers have finished.
        pool = ThreadPoolExecutor(max_workers=16)
        futures = {pool.submit(_fetch_upnp_description, url): ip
                   for ip, url in locations.items()}
        done, _pending = wait(futures, timeout=FETCH_DEADLINE)
        for future in done:
            try:
                info = future.result()
            except Exception:
                continue
            if info:
                results[futures[future]] = info
        pool.shutdown(wait=False, cancel_futures=True)
    return results
