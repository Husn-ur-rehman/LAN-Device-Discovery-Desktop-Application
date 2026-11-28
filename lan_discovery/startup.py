"""
The start-up steps the CLI and the UI both need: the administrator check and
UAC relaunch, the Npcap check, logging, and starting the DHCP listener.

Keeping them here means the two front ends can't drift apart, and neither has to
know how elevation works.
"""
import logging
import os
import sys

from collections import namedtuple
from scapy.all import conf

from .cache import load_cache
from .dhcp import start_dhcp_listener
from .network import get_local_network
from .paths import log_path, migrate_legacy_cache
from .privileges import check_admin, relaunch_as_admin

log = logging.getLogger("lan_discovery")

# What check_privileges() decided; the caller reports it in its own voice.
OK = "ok"                    # already elevated, carry on
RELAUNCHED = "relaunched"    # an elevated copy is starting, this process should exit
DECLINED = "declined"        # the user said no at the UAC prompt
UNSUPPORTED = "unsupported"  # not Windows, or already a relaunched copy: can't ask again

NPCAP_URL = "https://npcap.com/"

Session = namedtuple("Session", "net use_pcap cache")


def init_logging(verbose=False, to_file=False):
    """Console logging, plus the data folder's log file when a GUI has no console."""
    handlers = [logging.StreamHandler()]
    if to_file:
        try:
            handlers.append(logging.FileHandler(log_path(), encoding="utf-8"))
        except OSError:
            pass  # a missing log file must never stop the app starting
    logging.basicConfig(level=logging.INFO if verbose else logging.WARNING,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        handlers=handlers, force=True)


def check_privileges(module="lan_discovery", elevated=None):
    """
    Make sure we can open raw sockets, asking for elevation if we can't.

    `module` is what the elevated copy should run with -m, so the UI can relaunch
    itself rather than the CLI. `elevated` is the --elevated value: when it is
    set this process is already the relaunched copy, so don't ask a second time.
    Returns one of OK, RELAUNCHED, DECLINED, UNSUPPORTED.
    """
    if check_admin():
        if elevated:
            # Elevated processes start in System32; go back to where the user ran us.
            try:
                os.chdir(elevated)
            except OSError:
                log.warning("Could not return to %s", elevated, exc_info=True)
        return OK
    if os.name != "nt" or elevated:
        return UNSUPPORTED
    return RELAUNCHED if relaunch_as_admin(module=module) else DECLINED


def npcap_available():
    """
    True when scapy can send its own frames. Linux and macOS use native raw
    sockets; on Windows this needs Npcap. Without it the scan falls back to the
    OS's SendARP, which still works but has no passive capture or DHCP names.
    """
    return os.name != "nt" or bool(conf.use_pcap)


def begin_session(iface=None, force_range=False, use_cache=True, start_dhcp=True):
    """
    Detect the network, start the DHCP listener and load the cache.
    Call once per app start, after check_privileges() has returned OK.
    """
    migrate_legacy_cache()
    use_pcap = npcap_available()
    net = get_local_network(adapter=iface, force_range=force_range)
    if use_pcap and start_dhcp:
        start_dhcp_listener(iface=net.iface)
    return Session(net=net, use_pcap=use_pcap, cache={} if not use_cache else load_cache())


def npcap_notice():
    """The wording both front ends show when Npcap is missing."""
    return ("Npcap is not installed, so Windows' built-in ARP is being used instead. "
            "Devices and hostnames are still found, but without passive capture or "
            f"DHCP hostnames. For the most complete results install {NPCAP_URL} "
            "(tick 'WinPcap API-compatible mode').")
