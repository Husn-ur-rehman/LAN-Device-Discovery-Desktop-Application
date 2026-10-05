import struct
import time
from .common_functions import clean_name, LISTEN_WINDOW, _udp_socket, _listen

NETBIOS_PORT = 137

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


def netbios_resolve(ip_list, ctx, window=LISTEN_WINDOW):
    results = {}
    ip_set = set(ip_list)
    sock = _udp_socket(ctx.local_ip)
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

