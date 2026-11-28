import os
import sys
import json
import signal
import threading
import argparse

from .cache import save_cache, update_cache
from .scanner import scan_network, ScanCancelled
from .network import MAX_HOSTS, list_adapters
from . import startup


# Set by the Ctrl+C handler so a --watch wait ends at once instead of sitting
# out the rest of the interval.
_interrupted = threading.Event()


# ---------- Output ----------
def _cut(text, width):
    """Trim to exactly `width` characters, ending in "..." when truncated."""
    text = text or ""
    # width - 3 for the three dots: width - 4 left the result one short of the
    # column and threw away a character that fitted.
    return text if len(text) <= width else text[:width - 3] + "..."

def print_table(devices):
    width = 124
    print("\n" + "=" * width)
    print(f"{'IP Address':<16}{'MAC Address':<19}{'Vendor':<22}{'Hostname':<34}{'Source':<9}Details")
    print("-" * width)
    for d in devices:
        vendor = "(private MAC)" if d["private_mac"] else (d["vendor"] or "")
        notes = list(d["details"])
        if d["this_host"]:
            notes.insert(0, "this PC")
        if d["previous_mac"]:
            notes.append(f"was {d['previous_mac']}")
        if d["conflict"]:
            notes.append("IP CONFLICT: also " + ", ".join(d["conflict"]))
        print(f"{d['ip']:<16}{d['mac']:<19}{_cut(vendor, 22):<22}{_cut(d['hostname'], 34):<34}"
              f"{d['source']:<9}{'; '.join(notes)}")
    print("=" * width)
    private = sum(d["private_mac"] for d in devices)
    print(f"[*] Total active devices found: {len(devices)} ({private} with a private/randomised MAC)")


def cli_progress(stage, done, total, message=""):
    """scan_network()'s progress callback, printed the way the CLI always did."""
    if message:
        print(f"[*] {message}")


def _install_interrupt_handler():
    """
    Make Ctrl+C set _interrupted as well as raising KeyboardInterrupt, so a
    --watch wait wakes immediately. __main__.py still handles the exception.
    """
    def on_sigint(signum, frame):
        _interrupted.set()
        raise KeyboardInterrupt()
    try:
        signal.signal(signal.SIGINT, on_sigint)
    except (ValueError, OSError):
        pass  # not the main thread, or no signal support


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="Discover devices on the local network.")
    p.add_argument("--iface", help='adapter name or description, e.g. "Wi-Fi" (default: adapter with the default route)')
    p.add_argument("--list-adapters", action="store_true", help="print the adapters that can be scanned, then exit")
    p.add_argument("--passes", type=int, default=3, help="broadcast ARP passes (default 3)")
    p.add_argument("--timeout", type=float, default=2.0, help="seconds to wait for ARP replies per pass (default 2)")
    p.add_argument("--listen", type=float, default=0.0, help="extra seconds of passive ARP listening after the sweep")
    p.add_argument("--watch", type=float, metavar="SECONDS", help="rescan every SECONDS; DHCP keeps listening in between")
    p.add_argument("--json", metavar="FILE", help="also write results to a JSON file")
    p.add_argument("--no-cache", action="store_true", help="don't read or write known_devices.json")
    p.add_argument("--force-range", action="store_true", help=f"scan subnets larger than {MAX_HOSTS} hosts")
    p.add_argument("-v", "--verbose", action="store_true")
    # Set internally when the script relaunches itself through the UAC prompt.
    p.add_argument("--elevated", metavar="DIR", help=argparse.SUPPRESS)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    startup.init_logging(args.verbose)
    _install_interrupt_handler()

    if args.list_adapters:
        # Listing needs no elevation, so answer before asking for it.
        for a in list_adapters():
            print(f"{a.name:<28}{a.ip:<16}{'(default)' if a.is_default else '':<10}{a.description}")
        return

    status = startup.check_privileges(module="lan_discovery", elevated=args.elevated)
    if status == startup.RELAUNCHED:
        print("[*] Administrator rights are needed. Asking for approval ...")
        print("[*] The scan is running in the new Administrator window.")
        return
    if status == startup.DECLINED:
        print("[!] Administrator approval was declined, so the scan can't run.")
        sys.exit(1)
    if status == startup.UNSUPPORTED:
        print("[!] Error: This script requires Administrator privileges.")
        print("[!] Please run it again as Administrator (or with sudo).")
        sys.exit(1)

    session = startup.begin_session(iface=args.iface, force_range=args.force_range,
                                    use_cache=not args.no_cache)
    net, cache = session.net, session.cache

    print("=" * 60)
    print(f" Interface   : {net.iface.description or net.iface.name}")
    print(f" Local IP    : {net.local_ip}")
    print(f" Netmask     : {net.netmask}")
    print(f" Gateway     : {net.gateway or 'unknown'}")
    print(f" Target Range: {net.network}")
    print("=" * 60)

    if not session.use_pcap:
        print(f"[!] {startup.npcap_notice()}")

    while True:
        try:
            devices = scan_network(net, cache, passes=args.passes, timeout=args.timeout,
                                   listen=args.listen, use_pcap=session.use_pcap,
                                   progress=cli_progress)
        except ScanCancelled:
            print("[*] Scan stopped.")
            break
        print_table(devices)

        if not args.no_cache:
            save_cache(update_cache(cache, devices))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(devices, f, indent=2)

        if not args.watch:
            break
        print(f"\n[*] Next scan in {args.watch:.0f}s (Ctrl+C to stop)")
        # Event.wait rather than time.sleep: it returns promptly on Ctrl+C across
        # platforms, instead of possibly sitting out a long --watch interval.
        if _interrupted.wait(args.watch):
            break
