# Project Management

The project's current status, the issues found in review and testing, and the roadmap.

_Last updated: 2026-12-28_

## Current status

| Area | State |
|---|---|
| ARP discovery | Multi-pass broadcast + unicast re-check + passive capture |
| Adapter / subnet detection | Fixed: skips virtual adapters; netmask taken from the adapter's own route |
| mDNS | Rewritten: scapy DNS parser, reverse PTR + DNS-SD service browsing |
| NetBIOS | Rewritten: correct query encoding and response offset. Not yet confirmed against a live Windows host |
| LLMNR | Now unicast, as RFC 4795 requires |
| Gateway reverse DNS | New. Confirmed on a live network: resolves phones the old code missed |
| SSDP / UPnP | New |
| DHCP passive hostnames | Fixed MAC source; runs continuously with `--watch`; persisted in the cache |
| Private MAC handling | Detected, flagged, and linked across MAC rotation by hostname |
| GUI / desktop app | PySide6 window: adapter picker, scan in a worker thread, sortable/filterable table, export, auto-rescan |
| Desktop packaging | `pyinstaller packaging/lan-discovery-gui.spec` builds a single-file `.exe` with a `requireAdministrator` manifest; Npcap still not bundled, falls back to `SendARP` |
| Automated tests | `tests/`, 135 pytest cases; no admin rights or network needed |

## Field reports

### Devices missing on a large mesh network

- The test network was a Wi-Fi mesh (a main unit plus satellites) on a **/22** subnet.
- The devices showing `Unknown` had **private MACs** (bit `0x02` set in the first octet), so they were almost certainly phones.
- **Why devices were missing:** a /22 is 1022 addresses. The old code sent them all in one burst of broadcasts with a single 2 s wait. Wi-Fi sends broadcasts unacknowledged at the lowest rate (on a mesh they also cross the backhaul), and sleeping phones answer late. **So it was not only the window length.** The fix combines several passes, packet pacing (`inter`), unicast re-checks of known devices and passive listening. For maximum coverage, use `--passes 4 --listen 20` or `--watch`.

### A. Devices with randomised ("private") MAC addresses

iOS 14+, Android 10+ and Windows 10/11 use a random MAC per network. The real MAC **cannot** be recovered. What the tool now does:

- It flags these devices as `(private MAC)` and skips the vendor lookup.
- When a new private MAC reports the same hostname as a cached private MAC, the table shows `was <old MAC>` and the device keeps its first-seen date.

Still to do: fingerprint on DHCP option 55 (parameter request list) as well, for devices that send no hostname.

### B. Missing hostnames for phones and IoT devices

Why the old pipeline missed them: phones never answer NetBIOS or LLMNR, Android doesn't run an mDNS hostname responder, and the one-shot DHCP listener ran for only a couple of seconds.

What now covers them:

1. **Reverse DNS sent straight to the gateway.** Most routers register the name each client sends in DHCP. This works on the test network.
2. **DHCP listener** kept running with `--watch`, with results saved to `known_devices.json`.
3. **mDNS service browsing** (`_companion-link`, `_apple-mobdev2`, `_googlecast` and others) for iPhones, TVs and speakers.
4. **SSDP** friendly names for TVs and IoT devices.

Some devices will still never reveal a name. They show `Unknown` with any OS hint available.

## Known issues from the code review

| # | Issue | Status |
|---|---|---|
| 1 | NetBIOS `NUM_NAMES` read at offset 10 instead of 56, so it always returned nothing | Fixed |
| 2 | Netmask taken from the first matching route (could give a /32 or /4 "subnet") | Fixed: longest subnet route that contains our IP |
| 3 | `"Wi-Fi"` matched *Wi-Fi Direct Virtual Adapter*; IP/netmask came from a different adapter | Fixed (confirmed on a dev machine where the virtual adapter is listed first) |
| 4 | Hand-written DNS parser: no compression support, no type checks | Fixed: uses scapy's DNS layer |
| 5 | LLMNR PTR queries sent by multicast | Fixed: unicast |
| 6 | DHCP used `Ether.src` and accepted server ACKs, so it could mislabel the router | Fixed: uses `BOOTP.chaddr`, client message types only |
| 7 | DHCP merged once, seconds after startup | Fixed: `--watch` plus the persistent cache |
| 8 | NetBIOS and rDNS ran sequentially per host (could take over a minute) | Fixed: batched and concurrent; about 3.5 s for a /24 |
| 9 | scapy's `NBNSQueryRequest` encodes `*` wrongly (`ACAC…` instead of `CKAA…`) | Fixed: query built by hand |
| 10 | Single ARP pass | Fixed: `--passes`, unicast re-check, passive capture |
| 11 | 1024-byte receive buffer | Fixed: 9000 bytes |
| 12 | No `IP_MULTICAST_IF` | Fixed |
| 13 | Device-supplied names printed unsanitised (terminal escape injection) | Fixed: control characters stripped |
| 14 | Broad `except` blocks and no tracebacks | Improved: logging, `-v` for detail |
| 15 | Library code printed from threads | Fixed: `logging` |
| 16 | Windows-only admin check | Fixed: `geteuid()` on POSIX |
| 17 | Sweep included network and broadcast addresses | Fixed: `network.hosts()` |
| 18 | Some routers answer PTR queries with the IP itself as the name | Fixed: placeholder names are filtered out (found in live testing) |

## Roadmap

### Phase 1: Correctness
- [x] Fix the review issues above
- [x] Add `requirements.txt`
- [ ] Confirm NetBIOS against a live Windows host with the firewall rule allowed
- [ ] Test on a large (/22) mesh network, and compare device counts with the router's client list

### Phase 2: Structure
- [x] Rename `testing_02.py` and turn the code into a package, e.g. `lan_discovery/` with `network.py`, `arp.py`, `resolvers/`, `dhcp.py` and `cli.py`
- [x] Unit tests for the packet builders and parsers (pytest). The neighbour-cache and hostname-precedence logic is covered; the packet *builders* are still only exercised indirectly, so captured sample packets remain worth adding
- [ ] DHCP option-55 fingerprinting for private-MAC devices with no hostname

### Phase 3: Features
- [ ] Read the router's DHCP lease table where an API exists (e.g. OpenWrt, pfSense)
- [ ] Device history in SQLite (first seen, last seen, IP changes)
- [ ] Alerts for new and unknown devices
- [ ] Network security checks (scope still to be decided; see the notes in the chat)

### Phase 4: Desktop app
- [x] Choose a GUI toolkit: **PySide6**. It has a sortable table view, `QThread` for background work, and it packages with PyInstaller
- [x] Run scans in a worker thread and keep the UI responsive
- [x] Package with PyInstaller, including an Npcap install check and a UAC elevation manifest ([packaging/lan-discovery-gui.spec](packaging/lan-discovery-gui.spec); the Npcap check was already in `startup.py`). Built and confirmed the `.exe` embeds a `requireAdministrator` manifest and PyInstaller reports no missing `lan_discovery` modules; a real elevated run on a machine without Npcap is still worth doing once, since this build environment has Npcap installed

## Conventions

- **Branching:** `main` is always runnable. Work on `feature/<name>` or `fix/<issue#>` branches.
- **Commits:** imperative mood, one logical change per commit, and reference the issue number.
- **Changelog:** add anything user-visible to the `## [Unreleased]` section of
  [CHANGELOG.md](CHANGELOG.md) in the same commit as the change, and say why where it
  isn't obvious. A changelog that only lists file moves is no more use than `git log`.
- **Testing on real networks:** only scan networks you own or are authorised to scan. Record the adapter, OS build, Npcap version and router model when reporting a bug.
