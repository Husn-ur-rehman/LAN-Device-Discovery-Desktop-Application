import argparse
import ctypes
import json
import logging
import os
import subprocess
import sys
import time


#network or __innit__.py
# Scapy warns at import time when Npcap is missing; main() explains that itself.
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.all import conf


from lan_discovery.scanner import scan_network
from lan_discovery.dhcp import start_dhcp_listener
from lan_discovery.network import MAX_HOSTS, get_local_network

from lan_discovery.cache import load_cache, save_cache, update_cache
#every module will need it
log = logging.getLogger("lan_discovery")

#cache
CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_devices.json")


#privileges
def check_admin():
    """Ensure the script is running with elevated privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0

#privileges
def elevation_params():
    """Command line for the elevated copy: same script and arguments, plus where to continue from."""
    script = os.path.abspath(sys.argv[0])
    return subprocess.list2cmdline([script, *sys.argv[1:], f"--elevated={os.getcwd()}"])

#privileges
def relaunch_as_admin():
    """
    Re-run this script elevated in a new console window. Windows shows the UAC
    approval prompt; returns False if it was declined or failed.
    """
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, elevation_params(), os.getcwd(), 1)
    return rc > 32  # ShellExecute returns a value <= 32 on error (5 = UAC declined)



# ---------- Output ----------
#cli
def _cut(text, width):
    text = text or ""
    return text if len(text) < width else text[:width - 4] + "..."

#cli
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

#cli
def parse_args():
    p = argparse.ArgumentParser(description="Discover devices on the local network.")
    p.add_argument("--iface", help='adapter name or description, e.g. "Wi-Fi" (default: adapter with the default route)')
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
    return p.parse_args()

#cli
def main():
    args = parse_args()
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if not check_admin():
        if os.name == "nt" and not args.elevated:
            print("[*] Administrator rights are needed. Asking for approval ...")
            if relaunch_as_admin():
                print("[*] The scan is running in the new Administrator window.")
                return
            print("[!] Administrator approval was declined, so the scan can't run.")
            sys.exit(1)
        print("[!] Error: This script requires Administrator privileges.")
        print("[!] Please run it again as Administrator (or with sudo).")
        sys.exit(1)

    if args.elevated:
        # Elevated processes start in System32; go back to where the user ran the script.
        os.chdir(args.elevated)

    # Linux/macOS use native raw sockets; Windows needs Npcap for scapy's sweep and capture.
    use_pcap = os.name != "nt" or bool(conf.use_pcap)

    net = get_local_network(adapter=args.iface, force_range=args.force_range)
    print("=" * 60)
    print(f" Interface   : {net.iface.description or net.iface.name}")
    print(f" Local IP    : {net.local_ip}")
    print(f" Netmask     : {net.netmask}")
    print(f" Gateway     : {net.gateway or 'unknown'}")
    print(f" Target Range: {net.network}")
    print("=" * 60)

    if use_pcap:
        start_dhcp_listener(iface=net.iface)
    else:
        print("[!] Npcap is not installed: using Windows' built-in ARP instead.")
        print("    Devices and hostnames are still found, but without passive capture or DHCP")
        print("    hostnames. For the most complete results install https://npcap.com/")
        print("    (tick 'WinPcap API-compatible mode').")
    cache = {} if args.no_cache else load_cache()

    while True:
        devices = scan_network(net, cache, passes=args.passes, timeout=args.timeout,
                               listen=args.listen, use_pcap=use_pcap)
        print_table(devices)

        if not args.no_cache:
            save_cache(update_cache(cache, devices))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(devices, f, indent=2)

        if not args.watch:
            break
        print(f"\n[*] Next scan in {args.watch:.0f}s (Ctrl+C to stop)")
        time.sleep(args.watch)

# this becomes __main__.py 
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] Stopped.")
    except Exception as e:
        log.debug("Fatal error", exc_info=True)
        print(f"[!] An error occurred: {e}")
        sys.exit(1)
    finally:
        # The elevated copy runs in its own console, which closes on exit; keep it open to read the results.
        if any(arg.startswith("--elevated") for arg in sys.argv[1:]):
            try:
                input("\nPress Enter to close this window ...")
            except (EOFError, KeyboardInterrupt):
                pass
