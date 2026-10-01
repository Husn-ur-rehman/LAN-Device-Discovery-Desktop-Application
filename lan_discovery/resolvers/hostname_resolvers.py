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

import ipaddress
import logging
import re
import socket
import struct
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, wait
from urllib.parse import urlparse

from scapy.layers.dns import DNS, DNSQR

log = logging.getLogger(__name__)

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
LLMNR_PORT = 5355
NETBIOS_PORT = 137
DNS_PORT = 53
SSDP_ADDR = ("239.255.255.250", 1900)

LISTEN_WINDOW = 2.0  # seconds to collect replies
RECV_BUF = 9000      # mDNS replies can exceed 1500 bytes; a short buffer drops them on Windows

TYPE_A, TYPE_PTR, TYPE_TXT, TYPE_SRV = 1, 12, 16, 33

# Service types that phones, TVs, speakers and printers commonly advertise.
MDNS_SERVICE_TYPES = [
    "_services._dns-sd._udp.local",
    "_device-info._tcp.local",
    "_companion-link._tcp.local",   # iPhone / iPad / Mac
    "_apple-mobdev2._tcp.local",    # iPhone / iPad (Wi-Fi sync)
    "_airplay._tcp.local",
    "_raop._tcp.local",
    "_googlecast._tcp.local",       # Chromecast / Android TV / Nest
    "_spotify-connect._tcp.local",
    "_ipp._tcp.local",
    "_printer._tcp.local",
    "_smb._tcp.local",
    "_workstation._tcp.local",
    "_hap._tcp.local",              # HomeKit accessories
    "_http._tcp.local",
]

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


# ---------- helpers ----------

def clean_name(name, max_len=64):
    """Decode a name from the network and strip control characters (it is device-controlled)."""
    if name is None:
        return None
    if isinstance(name, bytes):
        name = name.decode("utf-8", errors="ignore")
    name = _CTRL.sub("", str(name)).strip().rstrip(".")
    return name[:max_len] or None


def ptr_name(ip):
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def ip_from_ptr_name(name):
    name = (clean_name(name) or "").lower()
    if not name.endswith(".in-addr.arpa"):
        return None
    parts = name[:-len(".in-addr.arpa")].split(".")
    if len(parts) != 4:
        return None
    try:
        return str(ipaddress.IPv4Address(".".join(reversed(parts))))
    except ValueError:
        return None


def is_placeholder_name(name, ip):
    """
    True for names that only restate the address, e.g. "192.0.2.5" or
    "192-0-2-5.lan". Some routers answer every PTR query like this.
    """
    if not name:
        return True
    first = name.lower().split(".")[0] if not re.fullmatch(r"[\d.]+", name) else name
    digits = re.sub(r"[^0-9]+", ".", first).strip(".")
    return digits in (ip, ".".join(reversed(ip.split("."))))


def _udp_socket(bind_ip="", port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    if hasattr(socket, "SIO_UDP_CONNRESET"):
        # Windows: stop ICMP port-unreachable replies from turning into recvfrom() errors.
        sock.ioctl(socket.SIO_UDP_CONNRESET, False)
    sock.bind((bind_ip, port))
    return sock


def _listen(sock, window, handler):
    """Call handler(data, src_ip) for every datagram received within the window."""
    sock.settimeout(0.25)
    end = time.time() + window
    while time.time() < end:
        try:
            data, addr = sock.recvfrom(RECV_BUF)
        except socket.timeout:
            continue
        except OSError:
            continue
        try:
            handler(data, addr[0])
        except Exception:
            log.debug("Bad reply from %s", addr[0], exc_info=True)


def _records(pkt):
    """All resource records in a parsed DNS packet (answer + authority + additional)."""
    out = []
    for section in (pkt.an, pkt.ns, pkt.ar):
        if section:
            out.extend(section if isinstance(section, list) else [section])
    return out


def _parse_dns(data):
    try:
        pkt = DNS(data)
    except Exception:
        return None
    return pkt if pkt.qr == 1 else None


def _txt_dict(rdata):
    items = rdata if isinstance(rdata, list) else [rdata]
    out = {}
    for item in items:
        text = item.decode("utf-8", errors="ignore") if isinstance(item, bytes) else str(item)
        key, _, value = text.partition("=")
        if key:
            out[key.lower()] = clean_name(value)
    return out


def _ptr_answer(data):
    """(ip, hostname) from a unicast DNS/LLMNR reverse-lookup reply, or None."""
    pkt = _parse_dns(data)
    if pkt is None:
        return None
    for rr in _records(pkt):
        if rr.type == TYPE_PTR:
            ip = ip_from_ptr_name(rr.rrname)
            name = clean_name(rr.rdata)
            if ip and name and not is_placeholder_name(name, ip):
                return ip, name
    return None


# ---------- mDNS ----------

class _MdnsCollector:
    def __init__(self):
        self.addr = {}     # host (lower) -> (host, ip)
        self.reverse = {}  # ip -> host
        self.srv = {}      # instance (lower) -> (target host, source ip)
        self.txt = {}      # instance (lower) -> {key: value}
        self.instances = {}  # instance (lower) -> instance
        self.types = set(t.lower() for t in MDNS_SERVICE_TYPES)  # service types already browsed
        self.new_types = set()
        self.lock = threading.Lock()

    def feed(self, data, src_ip):
        pkt = _parse_dns(data)
        if pkt is None:
            return
        with self.lock:
            for rr in _records(pkt):
                name = clean_name(rr.rrname, max_len=255)
                if not name:
                    continue
                key = name.lower()
                if rr.type == TYPE_A:
                    self.addr[key] = (name, str(rr.rdata))
                elif rr.type == TYPE_PTR:
                    target = clean_name(rr.rdata, max_len=255)
                    ip = ip_from_ptr_name(name)
                    if ip and target:
                        self.reverse[ip] = target
                    elif target and key == "_services._dns-sd._udp.local":
                        if target.lower() not in self.types:
                            self.new_types.add(target)
                    elif target:
                        self.instances[target.lower()] = target
                elif rr.type == TYPE_SRV:
                    self.srv[key] = (clean_name(rr.target, max_len=255), src_ip)
                    self.instances.setdefault(key, name)
                elif rr.type == TYPE_TXT:
                    self.txt[key] = _txt_dict(rr.rdata)

    def followups(self):
        """Queries still needed: SRV/TXT for bare instances, A for SRV targets."""
        with self.lock:
            questions = [(svc, TYPE_PTR) for svc in self.new_types]
            self.types.update(t.lower() for t in self.new_types)
            self.new_types.clear()
            questions += [(inst, TYPE_SRV) for key, inst in self.instances.items() if key not in self.srv]
            questions += [(inst, TYPE_TXT) for key, inst in self.instances.items() if key not in self.txt]
            questions += [(target, TYPE_A) for target, _ in self.srv.values()
                          if target and target.lower() not in self.addr]
        return questions

    def results(self, ip_set):
        out = {}
        with self.lock:
            for ip, host in self.reverse.items():
                if ip in ip_set:
                    out.setdefault(ip, {})["hostname"] = clean_name(host)
            for host, ip in self.addr.values():
                if ip in ip_set:
                    out.setdefault(ip, {}).setdefault("hostname", clean_name(host))

            for key, (target, src_ip) in self.srv.items():
                ip = self.addr.get((target or "").lower(), (None, src_ip))[1]
                if ip not in ip_set:
                    continue
                info = out.setdefault(ip, {})
                if target:
                    info.setdefault("hostname", clean_name(target))
                txt = self.txt.get(key, {})
                instance = self.instances.get(key, key)
                label = clean_name(instance.split("._")[0])
                info.setdefault("friendly", txt.get("fn") or label)
                model = txt.get("md") or txt.get("model") or txt.get("am")
                if model:
                    info.setdefault("model", model)
                info.setdefault("services", []).append(instance[len(instance.split("._")[0]) + 1:])

            # _device-info TXT records carry the model (e.g. "iPhone15,2") keyed by instance.
            for key, txt in self.txt.items():
                if key.endswith("._device-info._tcp.local") and txt.get("model"):
                    host = key.split("._")[0]
                    for h, ip in self.addr.values():
                        if h.lower().split(".")[0] == host and ip in ip_set:
                            out.setdefault(ip, {}).setdefault("model", txt["model"])
        return out


def _open_mdns_socket(local_ip):
    """
    Prefer binding to 5353 and joining the group, so normal multicast answers are
    received. If Windows won't share the port, fall back to an ephemeral port;
    responders then send "legacy unicast" replies straight back to us.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", MDNS_PORT))
        mreq = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(local_ip)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError:
        log.debug("Could not bind 5353, using legacy unicast mDNS")
        sock = _udp_socket(local_ip)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    return sock


def _send_mdns(sock, questions, per_packet=12):
    for i in range(0, len(questions), per_packet):
        chunk = questions[i:i + per_packet]
        pkt = DNS(id=0, rd=0, qd=[DNSQR(qname=name, qtype=qtype) for name, qtype in chunk])
        try:
            sock.sendto(bytes(pkt), (MDNS_GROUP, MDNS_PORT))
        except OSError:
            log.debug("mDNS send failed", exc_info=True)
        time.sleep(0.005)


def mdns_resolve(ip_list, local_ip, window=LISTEN_WINDOW):
    collector = _MdnsCollector()
    sock = _open_mdns_socket(local_ip)
    try:
        questions = [(ptr_name(ip), TYPE_PTR) for ip in ip_list]
        questions += [(svc, TYPE_PTR) for svc in MDNS_SERVICE_TYPES]
        _send_mdns(sock, questions)
        _listen(sock, window, collector.feed)

        # Round 1 browses newly seen service types; round 2 resolves their instances.
        for _ in range(2):
            followups = collector.followups()
            if not followups:
                break
            _send_mdns(sock, followups)
            _listen(sock, window / 2, collector.feed)
    finally:
        sock.close()
    return collector.results(set(ip_list))


# ---------- NetBIOS ----------

def build_nbstat_query(transaction_id):
    """NetBIOS node-status request for the wildcard name '*' (what `nbtstat -A` sends)."""
    raw_name = b"*" + b"\x00" * 15
    encoded = bytes(c for b in raw_name for c in (0x41 + (b >> 4), 0x41 + (b & 0x0F)))
    header = struct.pack(">HHHHHH", transaction_id & 0xFFFF, 0x0000, 1, 0, 0, 0)
    return header + b"\x20" + encoded + b"\x00" + struct.pack(">HH", 0x0021, 0x0001)


def parse_nbstat_response(data):
    """
    Return {"hostname", "workgroup"} from a node-status reply, or None.

    Layout: 12-byte header, RR name (34 bytes, or a 2-byte pointer), type(2),
    class(2), TTL(4), rdlength(2), NUM_NAMES(1), then 18-byte entries of
    name(15) + suffix(1) + flags(2).
    """
    if len(data) < 12 + 2 + 10 + 1:
        return None
    pos = 12
    if data[pos] & 0xC0 == 0xC0:
        pos += 2
    else:
        while pos < len(data) and data[pos] != 0:
            pos += data[pos] + 1
        pos += 1
    pos += 10
    if pos >= len(data):
        return None

    num_names = data[pos]
    pos += 1
    host = group = None
    for _ in range(num_names):
        entry = data[pos:pos + 18]
        if len(entry) < 18:
            break
        name = entry[:15].decode("ascii", errors="ignore").strip()
        suffix = entry[15]
        flags = struct.unpack(">H", entry[16:18])[0]
        if suffix == 0x00:
            if flags & 0x8000:
                group = group or name
            else:
                host = host or name
        pos += 18

    if not host:
        return None
    return {"hostname": clean_name(host), "workgroup": clean_name(group)}


def netbios_resolve(ip_list, local_ip, window=LISTEN_WINDOW):
    results = {}
    ip_set = set(ip_list)
    sock = _udp_socket(local_ip)
    try:
        for idx, ip in enumerate(ip_list):
            try:
                sock.sendto(build_nbstat_query(idx), (ip, NETBIOS_PORT))
            except OSError:
                pass
            time.sleep(0.001)

        def handle(data, src_ip):
            if src_ip in ip_set:
                parsed = parse_nbstat_response(data)
                if parsed:
                    results[src_ip] = parsed

        _listen(sock, window, handle)
    finally:
        sock.close()
    return results


# ---------- LLMNR / DNS (unicast reverse PTR) ----------

def _unicast_ptr(ip_list, local_ip, server_for, window, rd):
    results = {}
    ip_set = set(ip_list)
    sock = _udp_socket(local_ip)
    try:
        for idx, ip in enumerate(ip_list):
            query = DNS(id=idx & 0xFFFF, rd=rd, qd=[DNSQR(qname=ptr_name(ip), qtype=TYPE_PTR)])
            try:
                sock.sendto(bytes(query), server_for(ip))
            except OSError:
                pass
            time.sleep(0.001)

        def handle(data, _src_ip):
            answer = _ptr_answer(data)
            if answer and answer[0] in ip_set:
                results[answer[0]] = {"hostname": answer[1]}

        _listen(sock, window, handle)
    finally:
        sock.close()
    return results


def llmnr_resolve(ip_list, local_ip, window=LISTEN_WINDOW):
    """RFC 4795 requires reverse LLMNR queries to go unicast to the target itself."""
    return _unicast_ptr(ip_list, local_ip, lambda ip: (ip, LLMNR_PORT), window, rd=0)


def gateway_dns_resolve(ip_list, local_ip, gateway, window=LISTEN_WINDOW):
    """Many home routers answer PTR queries with the hostname the client sent in DHCP."""
    if not gateway:
        return {}
    return _unicast_ptr(ip_list, local_ip, lambda _ip: (gateway, DNS_PORT), window, rd=1)


def system_rdns_resolve(ip_list, timeout=3.0):
    """OS resolver, in parallel, with an overall deadline."""
    results = {}

    def lookup(ip):
        try:
            name = clean_name(socket.gethostbyaddr(ip)[0])
            if not is_placeholder_name(name, ip):
                results[ip] = {"hostname": name}
        except OSError:
            pass

    if not ip_list:
        return results
    pool = ThreadPoolExecutor(max_workers=min(32, len(ip_list)))
    futures = [pool.submit(lookup, ip) for ip in ip_list]
    wait(futures, timeout=timeout)
    pool.shutdown(wait=False, cancel_futures=True)
    return dict(results)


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


def ssdp_resolve(ip_list, local_ip, window=LISTEN_WINDOW):
    ip_set = set(ip_list)
    locations = {}
    sock = _udp_socket(local_ip)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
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


# ---------- orchestration ----------

def resolve_all(ip_list, local_ip, gateway=None, window=LISTEN_WINDOW):
    """
    Run every resolver concurrently. Returns {ip: {source: info}} where source is
    one of "mdns", "netbios", "llmnr", "dns", "ssdp", "rdns".
    """
    jobs = {
        "mdns": lambda: mdns_resolve(ip_list, local_ip, window),
        "netbios": lambda: netbios_resolve(ip_list, local_ip, window),
        "llmnr": lambda: llmnr_resolve(ip_list, local_ip, window),
        "dns": lambda: gateway_dns_resolve(ip_list, local_ip, gateway, window),
        "ssdp": lambda: ssdp_resolve(ip_list, local_ip, window),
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
