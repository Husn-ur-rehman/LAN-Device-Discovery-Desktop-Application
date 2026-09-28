import sys
import ctypes
import socket
import struct
import ipaddress
import threading
import time
from DHCP_Listener import start_dhcp_listener, merge_into_devices  
from scapy.all import conf, ARP, Ether, srp, IP, UDP, NBNSQueryRequest, sr1

MDNS_ADDR = ("224.0.0.251", 5353)
LLMNR_ADDR = ("224.0.0.252", 5355)
LISTEN_WINDOW = 1.5  # seconds to collect multicast replies


def check_admin():
    """Ensure the script is running with elevated privileges."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def get_local_network(target_adapter_name="Wi-Fi"):
    """Detect the active interface, local IP, netmask, and calculate the target subnet."""
    route_iface, local_ip, gateway = conf.route.route("8.8.8.8")

    selected_iface = route_iface
    for _, iface_item in conf.ifaces.items():
        if target_adapter_name.lower() in iface_item.name.lower() or \
           target_adapter_name.lower() in iface_item.description.lower():
            selected_iface = iface_item
            break

    conf.iface = selected_iface

    netmask = "255.255.255.0"
    for net, mask, gw, dev, addr, metric in conf.route.routes:
        if addr == local_ip and dev == route_iface and mask > 0:
            netmask = socket.inet_ntoa(struct.pack("!I", mask))
            break

    network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
    return selected_iface, local_ip, netmask, network


# ---------- Hostname resolution pipeline: mDNS -> LLMNR -> NetBIOS -> reverse DNS ----------

def build_ptr_query(ip, query_id=0x0000):
    """Build a raw DNS-format PTR query for an IPv4 address (used for both mDNS/LLMNR)."""
    octets = ip.split(".")[::-1]
    name = ".".join(octets) + ".in-addr.arpa"
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    qname = labels + b"\x00"

    header = struct.pack(">HHHHHH", query_id, 0x0000, 1, 0, 0, 0)
    question = qname + struct.pack(">HH", 12, 1)  # type PTR, class IN
    return header + question


def parse_ptr_response(data):
    """Extract the PTR name from a DNS-format response, if present."""
    try:
        ancount = struct.unpack(">H", data[6:8])[0]
        if ancount == 0:
            return None
        pos = 12
        while data[pos] != 0:
            pos += data[pos] + 1
        pos += 5  # null byte + qtype(2) + qclass(2)

        pos += 2  # name pointer
        pos += 8  # type(2) class(2) ttl(4)
        rdlength = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        rdata = data[pos:pos + rdlength]

        labels = []
        i = 0
        while i < len(rdata) and rdata[i] != 0:
            length = rdata[i]
            labels.append(rdata[i + 1:i + 1 + length].decode(errors="ignore"))
            i += length + 1
        return ".".join(labels) if labels else None
    except Exception:
        return None


def send_batch_queries(ip_list, mcast_addr, ttl=2):
    """Send one PTR query per IP to a multicast address, return the socket for listening."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
    sock.settimeout(0.2)

    for idx, ip in enumerate(ip_list):
        query = build_ptr_query(ip, query_id=idx)
        try:
            sock.sendto(query, mcast_addr)
        except Exception:
            pass
        time.sleep(0.002)

    return sock


def listen_for_replies(sock, window=LISTEN_WINDOW):
    """Collect (source_ip, hostname) pairs for the given time window."""
    results = {}
    sock.settimeout(0.3)
    end_time = time.time() + window
    while time.time() < end_time:
        try:
            data, addr = sock.recvfrom(1024)
            name = parse_ptr_response(data)
            if name:
                results[addr[0]] = name.rstrip(".")
        except socket.timeout:
            continue
        except Exception:
            continue
    return results


def mdns_llmnr_batch_resolve(ip_list):
    """Query all IPs via mDNS and LLMNR in parallel batches, return {ip: hostname}."""
    resolved = {}

    def run(mcast_addr):
        sock = send_batch_queries(ip_list, mcast_addr)
        found = listen_for_replies(sock)
        sock.close()
        resolved.update(found)

    t1 = threading.Thread(target=run, args=(MDNS_ADDR,))
    t2 = threading.Thread(target=run, args=(LLMNR_ADDR,))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    return resolved


def netbios_resolve(ip, timeout=0.8):
    """Fallback: NetBIOS Name Service query on port 137 (Windows-native names)."""
    try:
        pkt = IP(dst=ip) / UDP(dport=137) / NBNSQueryRequest(QUESTION_NAME="*", QUESTION_TYPE=0x21)
        resp = sr1(pkt, timeout=timeout, verbose=False)
        if resp is None:
            return None
        if resp.haslayer(UDP):
            payload = bytes(resp[UDP].payload)
            # Byte 10 is NUM_NAMES; entries start at byte 11, each 18 bytes,
            # name field is first 15 bytes (space-padded).
            if len(payload) > 11:
                num_names = payload[10]
                if num_names > 0:
                    raw_name = payload[11:11 + 15]
                    return raw_name.decode(errors="ignore").strip()
        return None
    except Exception:
        return None


def reverse_dns_resolve(ip):
    """Last resort: standard reverse DNS lookup."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def resolve_hostnames(ip_list):
    """
    Full pipeline: batch mDNS+LLMNR first (fast, parallel),
    then NetBIOS + reverse DNS per-IP only for whatever's left unresolved.
    Returns {ip: hostname_or_'Unknown'}.
    """
    results = {ip: None for ip in ip_list}

    batch_results = mdns_llmnr_batch_resolve(ip_list)
    for ip, name in batch_results.items():
        if ip in results:
            results[ip] = name

    remaining = [ip for ip, name in results.items() if name is None]
    for ip in remaining:
        name = netbios_resolve(ip)
        if not name:
            name = reverse_dns_resolve(ip)
        results[ip] = name or "Unknown"

    return results




# ---------- ARP scan ----------

def scan_network(target_subnet, iface_obj=None):
    """Perform Layer 2 ARP scan across the subnet, then resolve hostnames for all replies."""
    print(f"\n[*] Scanning subnet: {target_subnet} ...")

    arp_request = ARP(pdst=str(target_subnet))
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    srp_args = {"timeout": 2, "verbose": False}
    if iface_obj:
        srp_args["iface"] = iface_obj

    answered, _ = srp(packet, **srp_args)

    ip_mac_map = {}
    for send, recv in answered:
        ip_mac_map[recv.psrc] = recv.hwsrc.upper()

    if not ip_mac_map:
        return []

    print(f"[*] Resolving hostnames for {len(ip_mac_map)} device(s) ...")
    hostnames = resolve_hostnames(list(ip_mac_map.keys()))

    devices = [
        {"ip": ip, "mac": mac, "hostname": hostnames.get(ip, "Unknown")}
        for ip, mac in ip_mac_map.items()
    ]
    devices = merge_into_devices(devices)

    return sorted(devices, key=lambda x: ipaddress.IPv4Address(x["ip"]))


if __name__ == "__main__":
    if not check_admin():
        print("[!] Error: This script requires Administrator privileges.")
        print("[!] Please open PowerShell/CMD as Administrator and run again.")
        sys.exit(1)

    try:
        iface, local_ip, netmask, subnet = get_local_network(target_adapter_name="Wi-Fi")

        print("=" * 60)
        print(f" Interface   : {iface.description if hasattr(iface, 'description') else iface}")
        print(f" Local IP    : {local_ip}")
        print(f" Netmask     : {netmask}")
        print(f" Target Range: {subnet}")
        print("=" * 60)

        start_dhcp_listener(iface=iface)  # Start DHCP listener in background thread
        results = scan_network(subnet, iface_obj=iface)

        print("\n" + "=" * 60)
        print(f"{'IP Address':<16} {'MAC Address':<20} {'Hostname'}")
        print("-" * 60)

        for device in results:
            print(f"{device['ip']:<16} {device['mac']:<20} {device['hostname']}")

        print("=" * 60)
        print(f"[*] Total active devices found: {len(results)}")

    except Exception as e:
        print(f"[!] An error occurred: {e}")