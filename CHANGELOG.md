# Changelog

All notable changes to this project are recorded here, newest first. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [semantic versioning](https://semver.org/).

Each entry says what changed and, where it isn't obvious, *why* — a changelog
that only lists file moves is no more use than `git log`.

## [Unreleased]

### Added

- **PyInstaller packaging** (`packaging/lan-discovery-gui.spec`,
  `packaging/run_gui.py`). `pyinstaller packaging/lan-discovery-gui.spec
  --distpath dist --workpath build/pyinstaller` builds a single-file,
  windowed `dist/lan-discovery-gui.exe` with a `requireAdministrator`
  manifest baked in (`uac_admin=True`), so Windows asks for elevation before
  the process starts and `check_privileges()` finds it already elevated. The
  launcher script exists only because PyInstaller runs its entry file as
  `__main__`, where `lan_discovery/gui/__main__.py`'s relative imports don't
  resolve; it imports that module properly instead of being run as it.
- **Desktop app** (`python -m lan_discovery.gui`, or `lan-discovery-gui` once
  installed). PySide6 window with an adapter picker, Scan and Stop, a progress
  bar, a free-text filter and the CLI's six columns. The scan runs in a
  `QThread`, so the window stays responsive and Stop takes effect at the
  scanner's next checkpoint.
- **Row marking** in the device table: an IP conflict, a device not previously
  in the cache, and this PC each get their own tint, with the same annotations
  the CLI prints in the Details column.
- **Export** the device list to CSV or JSON from the File menu. The CSV is
  written with a BOM, because Excel otherwise reads UTF-8 as the local codepage.
- **Auto-rescan** toggle with an interval, the UI's equivalent of `--watch`. It
  uses a single-shot timer rearmed after each scan, so a slow scan cannot
  overlap the next one. The DHCP listener keeps running in between.
- **Per-user data folder** (`lan_discovery/paths.py`): `%LOCALAPPDATA%\LAN
  Discovery` on Windows, `~/Library/Application Support/lan-discovery` on macOS,
  `$XDG_DATA_HOME` on Linux. Holds the cache, the UI settings and a log file.
  A `known_devices.json` left in the repo root by an earlier version is moved
  there on first run.
- **`network.list_adapters()`** returning the usable adapters for the UI's
  picker, with the default-route adapter first. Also exposed as the CLI's
  `--list-adapters`, which answers before asking for elevation, because
  listing adapters needs none.
- **`lan_discovery/startup.py`**, holding the start-up steps the CLI and the UI
  both need: the admin check and UAC relaunch, the Npcap check, logging, and
  starting the DHCP listener.
- **A pytest suite** (`tests/`, 106 tests). None of it needs admin rights or
  touches the network; the Qt tests run offscreen and skip if PySide6 is absent.
- **`CHANGELOG.md`** — this file.

### Changed

- `scan_network()` takes an optional `progress(stage, done, total, message)`
  callback and a `threading.Event` cancel flag, and prints nothing. It could not
  previously be driven from a UI thread at all. Cancelling raises
  `ScanCancelled`, and the passive capture is still stopped on the way out so
  the handle is released.
- `arp_sweep()` reports each pass under its own `STAGE_PASS` rather than reusing
  `"sweep"`. The whole-scan stage count is 3 and so is the default pass count,
  so a caller driving a single progress bar could not otherwise tell a pass tick
  from a stage tick.
- `pyproject.toml` now pins `scapy>=2.6` to match `requirements.txt`, requires
  PySide6, and declares the `lan-discovery` and `lan-discovery-gui` commands.
  The GUI goes under `[project.gui-scripts]` so Windows builds it without a
  console window.
- README rewritten: "Usage" and "Project layout" still described
  `testing_02.py`, which no longer exists.

### Fixed

- **DHCP listener could not be stopped, and did not follow an adapter change.**
  It used `sniff()` with no stop mechanism, so switching adapters in the GUI left
  the old listener sniffing the interface just left, recording MACs from a subnet
  no longer being scanned. Now uses `AsyncSniffer` behind a module handle;
  starting is idempotent per interface, and the handle is released on close.
- The DHCP record store grew without bound; capped at `MAX_RECORDS` with
  least-recently-seen eviction.
- `_open_mdns_socket()` leaked a socket when `bind()` succeeded but
  `IP_ADD_MEMBERSHIP` failed — one descriptor per scan under `--watch`.
- `system_rdns_resolve()` copied its result dict while lookups left running by
  `shutdown(wait=False)` could still be writing to it; now locked.
- SSDP had no overall deadline for fetching UPnP descriptions, so slow devices
  could hold the scan open after every other resolver had finished.
- `closeEvent` read `self.thread` twice with a cancel in between; `_finish()`
  nulls it, so the second read could be `None`. Now holds a local reference.
- `_cut()` sliced `width - 4` but appended a 3-character ellipsis, so truncated
  cells were one character short of the column.
- `--watch` waited in `time.sleep()`; Ctrl+C now ends the wait immediately.
- `sendarp_sweep()` states its own Windows requirement instead of relying on the
  caller's `use_pcap` check.
- Both `QApplication` sites go through `instance()` first, since constructing a
  second one in a process aborts.

- `os_neighbor_cache()` matched only the Windows `arp -a` layout, so on Linux
  and macOS — where entries read `? (192.168.1.1) at aa:bb:cc:dd:ee:ff [ether]
  on eth0` — it returned nothing and the unicast re-check of known devices never
  ran. It now parses that form and `ip neigh show`, pads the single-digit octets
  macOS prints, and merges both sources, since net-tools is optional on current
  Linux.
- The cache was written next to the package, which is `site-packages` after
  `pip install .`: read-only on many systems and wiped on upgrade. `CACHE_FILE`
  was also a module constant used as a default argument, so the path was frozen
  at import time; it is now resolved per call.
- `elevation_params()` hard-coded `-m lan_discovery`, so a relaunched UI would
  have come back as the CLI. The module is a parameter, and a stale `--elevated`
  is stripped so the child is given exactly one.
- The GUI's rescan timer was used before it was created: restoring the saved
  settings sets the spin boxes, which fires `valueChanged` while the window is
  still being built. Qt swallowed the traceback, so this failed silently.
- `.env/` is named in `.gitignore`. `venv` writes its own `.gitignore`
  containing `*`, so the folder was already excluded, but that protection
  disappears if the venv is rebuilt by a tool that doesn't write one.
- Replaced `invalidateFilter()` with `invalidate()`: PySide6 6.12 deprecates
  every `invalidate*Filter` variant.

## [0.1.0] — 2026-10-05

Merged as [#2](https://github.com/Husn-ur-rehman/LAN-Device-Discovery-Desktop-Application/pull/2).

### Changed

- Turned the single `testing_02.py` script into the `lan_discovery` package:
  `network.py`, `arp.py`, `mac.py`, `cache.py`, `scanner.py`, `privileges.py`,
  `cli.py`, `dhcp.py` and `__main__.py`, with the hostname resolvers split into
  `resolvers/` (`mdns.py`, `netbios.py`, `llmnr.py`, `ssdp.py`,
  `common_functions.py`). Logic unchanged; live scans matched the old script.
- The UAC relaunch re-runs the package as a module rather than the old script.
- Added `pyproject.toml`.

## [0.0.1] — 2026-09-28

Merged as [#1](https://github.com/Husn-ur-rehman/LAN-Device-Discovery-Desktop-Application/pull/1).

The discovery and hostname-resolution overhaul. Fixed the 18 issues listed under
"Known issues from the code review" in [Manage.md](Manage.md), including:

### Added

- Multi-pass broadcast ARP with packet pacing, unicast re-checks of known
  devices, and passive ARP capture during the scan — a single pass with one 2 s
  wait missed sleeping phones on a large Wi-Fi mesh.
- Reverse DNS sent straight to the gateway, which resolves the phones every
  other method missed, since most routers register the name a client sends in
  DHCP.
- SSDP/UPnP friendly names, and mDNS DNS-SD service browsing.
- Private (randomised) MAC detection, flagged and linked across MAC rotation by
  hostname, so a rotated device keeps its first-seen date.
- `requirements.txt`, `README.md` and `Manage.md`.

### Fixed

- NetBIOS read `NUM_NAMES` at offset 10 instead of 56, so it always returned
  nothing.
- The netmask came from the first matching route, which could yield a `/32` or
  a `/4`; it now uses the longest subnet route containing our IP.
- `"Wi-Fi"` matched *Wi-Fi Direct Virtual Adapter*, taking the IP and netmask
  from a different adapter.
- The hand-written DNS parser had no compression support and no type checks;
  replaced with scapy's DNS layer.
- LLMNR PTR queries were multicast; they are unicast, as RFC 4795 requires.
- DHCP used `Ether.src` and accepted server ACKs, so it could mislabel the
  router; it now uses `BOOTP.chaddr` and client message types only.
- NetBIOS and rDNS ran sequentially per host, taking over a minute; batched and
  concurrent, about 3.5 s for a /24.
- scapy's `NBNSQueryRequest` encodes `*` incorrectly, so the query is built by
  hand.
- Device-supplied names were printed unsanitised, allowing terminal escape
  injection; control characters are stripped.
- The sweep included the network and broadcast addresses.
- Some routers answer PTR queries with the IP itself as the name; placeholder
  names are filtered out.
