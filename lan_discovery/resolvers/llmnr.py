import threading
import time
import socket

from concurrent.futures import ThreadPoolExecutor, wait
from scapy.layers.dns import DNS, DNSQR
from .common_functions import _udp_socket, ptr_name, _ptr_answer, _listen, clean_name, is_placeholder_name
from .common_functions import TYPE_PTR, LISTEN_WINDOW

LLMNR_PORT = 5355
DNS_PORT = 53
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


def llmnr_resolve(ip_list, ctx, window=LISTEN_WINDOW):
    """RFC 4795 requires reverse LLMNR queries to go unicast to the target itself."""
    return _unicast_ptr(ip_list, ctx.local_ip, lambda ip: (ip, LLMNR_PORT), window, rd=0)


def gateway_dns_resolve(ip_list, ctx, window=LISTEN_WINDOW):
    """Many home routers answer PTR queries with the hostname the client sent in DHCP."""
    if not ctx.gateway:
        return {}
    return _unicast_ptr(ip_list, ctx.local_ip, lambda _ip: (ctx.gateway, DNS_PORT), window, rd=1)


def system_rdns_resolve(ip_list, timeout=3.0):
    """OS resolver, in parallel, with an overall deadline."""
    results = {}
    # The deadline is enforced with shutdown(wait=False), so lookups that are
    # already running keep writing after it passes. Without this lock the final
    # copy can iterate the dict while a late worker inserts into it.
    results_lock = threading.Lock()

    def lookup(ip):
        try:
            name = clean_name(socket.gethostbyaddr(ip)[0])
            if not is_placeholder_name(name, ip):
                with results_lock:
                    results[ip] = {"hostname": name}
        except OSError:
            pass

    if not ip_list:
        return results
    pool = ThreadPoolExecutor(max_workers=min(32, len(ip_list)))
    futures = [pool.submit(lookup, ip) for ip in ip_list]
    wait(futures, timeout=timeout)
    pool.shutdown(wait=False, cancel_futures=True)
    with results_lock:
        return dict(results)

