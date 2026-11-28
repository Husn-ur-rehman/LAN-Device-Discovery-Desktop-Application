import threading
import socket
import logging
import time

from .common_functions import _parse_dns, _records, clean_name, ip_from_ptr_name, _txt_dict, _udp_socket, ptr_name, _listen
from .common_functions import TYPE_A, TYPE_PTR, TYPE_SRV, TYPE_TXT, LISTEN_WINDOW
from scapy.layers.dns import DNS, DNSQR

log = logging.getLogger(__name__)

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353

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
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", MDNS_PORT))
        mreq = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(local_ip)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    except OSError:
        log.debug("Could not bind 5353, using legacy unicast mDNS")
        # Close the half-set-up socket before replacing it. bind() can succeed and
        # IP_ADD_MEMBERSHIP still fail, which used to leak the descriptor; with
        # --watch that leaks one per scan.
        if sock is not None:
            sock.close()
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


def mdns_resolve(ip_list, ctx, window=LISTEN_WINDOW):
    collector = _MdnsCollector()
    sock = _open_mdns_socket(ctx.local_ip)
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

