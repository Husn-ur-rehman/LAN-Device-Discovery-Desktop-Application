# LAN Device Discovery

A Windows tool that finds the devices on your local network. For each device it reports the **IP address**, **MAC address**, **vendor** and **hostname**, plus extra details (friendly name, model, OS hint) when a device reveals them.

> Status: command-line prototype. The desktop GUI is planned. See [Manage.md](Manage.md) for status, known issues and the roadmap, and [This week's tasks](#this-weeks-tasks-hrk) for the current work.

## How it works

1. **Adapter and subnet detection** (`get_local_network`): uses the adapter that carries the default route, or the one you name with `--iface`. Virtual adapters such as *Wi-Fi Direct* are skipped. The netmask and gateway come from that adapter's own route. Subnets larger than a /20 are limited to the local /24 unless you pass `--force-range`.
2. **Device discovery** (`scan_network`):
   - A broadcast ARP sweep, repeated up to `--passes` times for addresses that haven't answered yet.
   - Unicast ARP to devices seen before (from the OS ARP cache and `known_devices.json`). Wi-Fi retries unicast frames but not broadcasts.
   - Passive ARP capture during the scan, which catches devices that talk but missed the sweep.
3. **Hostname resolution** (`hostname_resolvers.py`): the resolvers run concurrently, and each one sends a single batch covering every IP.

   | Resolver | Good for |
   |---|---|
   | mDNS reverse PTR + DNS-SD service browsing | Apple devices, Linux, Chromecast/Android TV, printers, HomeKit |
   | NetBIOS node status | Windows PCs |
   | LLMNR (unicast) | Windows PCs |
   | Reverse DNS sent to the gateway | **Phones**: most routers register the hostname clients send in DHCP |
   | SSDP / UPnP | Friendly names for TVs, media boxes, NAS, smart-home devices |
   | OS reverse DNS | Last resort, for anything still unresolved |

4. **Passive DHCP** (`DHCP_Listener.py`): records the hostname, vendor class and fingerprint that clients announce whenever they join or renew.
5. **Known-device cache** (`known_devices.json`): remembers hostnames across runs, so a device that stays quiet this time still gets a name.

When several sources answer, the hostname is taken in this order: mDNS → NetBIOS → DHCP → LLMNR → gateway DNS → OS rDNS → SSDP/mDNS friendly name → cache. The **Source** column shows which one won.

## Private (randomised) MAC addresses

Phones and recent Windows versions use a random MAC per Wi-Fi network. The real MAC cannot be recovered, so the tool:

- flags these devices as `(private MAC)` and skips the vendor lookup for them;
- identifies them by hostname instead. When a new private MAC reports the same hostname as an older one, the table shows `was <old MAC>` and the cache keeps its first-seen date.

## Project layout

| File | Purpose |
|---|---|
| `testing_02.py` | Entry point: CLI, adapter/subnet detection, ARP discovery, merge, cache, output |
| `hostname_resolvers.py` | mDNS, NetBIOS, LLMNR, gateway DNS, SSDP and rDNS resolvers |
| `DHCP_Listener.py` | Background DHCP sniffer with OS hints |
| `requirements.txt` | Python dependencies |

## Requirements

- Windows 10/11 (Linux works too when run as root)
- Python 3.8+
- `pip install -r requirements.txt`
- [Npcap](https://npcap.com/), with *WinPcap API-compatible mode* enabled. **Recommended, but optional:** without it the script falls back to Windows' built-in ARP (`SendARP`). That still finds devices and hostnames, but it is slower and has no passive capture or DHCP hostnames.

On the first run, Windows Firewall may ask whether Python can accept connections. **Allow it on private networks**, otherwise the mDNS, NetBIOS and SSDP replies are blocked.

## Usage

Run from any PowerShell or CMD window; you don't need to open it as Administrator. If the script isn't elevated, Windows shows the admin approval (UAC) prompt. After you click **Yes**, the scan runs in a new Administrator window, which stays open until you press Enter. If you click **No**, the script exits.

```powershell
python testing_02.py                     # one scan on the default adapter
python testing_02.py --iface "Wi-Fi"     # pick an adapter by name or description
python testing_02.py --passes 4 --listen 20   # slower, more thorough (sleepy phones and IoT devices)
python testing_02.py --watch 60          # rescan every minute; DHCP keeps listening in between
python testing_02.py --json devices.json # also save the results as JSON
python testing_02.py -v                  # verbose logging
```

| Option | Default | Meaning |
|---|---|---|
| `--iface NAME` | default-route adapter | Adapter name or description to scan on |
| `--passes N` | 3 | Broadcast ARP passes |
| `--timeout S` | 2 | Seconds to wait for replies per pass |
| `--listen S` | 0 | Extra seconds of passive ARP listening after the sweep |
| `--watch S` | off | Rescan every S seconds |
| `--json FILE` | off | Write the results to a JSON file |
| `--no-cache` | off | Don't read or write `known_devices.json` |
| `--force-range` | off | Allow sweeping subnets larger than 4094 hosts |

## Tips for finding every device

- **Use `--watch`** for a few minutes, or run the scan when devices join the network. DHCP hostnames only appear when a device joins or renews its lease.
- **Wake phones up** (unlock the screen) before scanning. In power-save mode they answer ARP late or not at all.
- **Guest networks and "AP/client isolation"** hide devices from each other. No scanner can see through that.
- Some devices never reveal a name, for example an Android phone with a private MAC on a router that doesn't register DHCP names. These show `Unknown`, with whatever OS hint DHCP gave.

## This week's tasks (HRK)

**Week of 5–9 October 2026.** Goal for Friday: a working desktop app (scan, device table, export) built on the `lan_discovery` package, with the package cleaned up so the UI can use it as a library.

The package refactor was reviewed and tested on 5 October. The logic is unchanged from `main`, live scans match the old script, and the UAC relaunch works. The follow-ups from that review are in part 1.

| Day | Focus |
|---|---|
| Tue 6 Oct | Part 1: refine the scan process |
| Wed 7 Oct | Part 2: choose the UI toolkit, build the main window, run scans in a worker thread |
| Thu 8 Oct | Part 2: elevation, Npcap notice, auto-rescan. Part 3: data folder, export |
| Fri 9 Oct | Part 3: `pyproject.toml`, packaging. Live network tests, then a pull request to `main` |

### 1. Refine the scan process

- [ ] **Fix this README.** "Usage" and "Project layout" still describe `testing_02.py`, which no longer exists. Switch to `python -m lan_discovery` (run from the repo root, or after `pip install .`) and list the new modules. Tick the package item in [Manage.md](Manage.md).
- [ ] **Make the scanner usable as a library.** [scanner.py](lan_discovery/scanner.py) reports progress with `print()`. Replace that with an optional `progress(stage, done, total)` callback and a cancel flag (a `threading.Event`) that is checked between ARP passes and before hostname resolution. The CLI prints its current messages through the callback. *Done when:* `scan_network()` prints nothing and can be stopped part-way through.
- [ ] **Move the start-up checks out of `cli.main()`.** The UI also needs the admin check, the Npcap check (`use_pcap`) and the DHCP listener start, so put them in one shared function that both the CLI and the UI call.
- [ ] **List adapters.** Add `list_adapters()` to [network.py](lan_discovery/network.py). It returns the usable adapters (name, description, IP) for the UI's adapter picker.
- [ ] **OS neighbour cache on Linux and macOS.** `os_neighbor_cache()` in [arp.py](lan_discovery/arp.py) only parses the Windows `arp -a` format, so it finds nothing on Linux or macOS. Also parse `? (192.168.1.1) at aa:bb:cc:dd:ee:ff ...`, or read `ip neigh` on Linux.
- [ ] **Add tests to the repo.** Create `tests/` with pytest. Aliyan has a 77-case suite from the 5 October review to start from. It covers every module and runs without admin rights.
- [ ] **Live checks** left over from Manage.md Phase 1: confirm NetBIOS against a Windows host with the firewall rule allowed, and test on a /22 mesh network against the router's client list.

### 2. Desktop UI

- [ ] **Choose the toolkit** and record the decision in Manage.md. Recommendation: **PySide6**. It has a sortable table widget and `QThread` for background work, and it packages well with PyInstaller.
- [ ] **Main window** in `lan_discovery/gui/`, started with `python -m lan_discovery.gui`. It has an adapter picker, **Scan** and **Stop** buttons, a progress bar showing the current stage, and a status bar with the device count and the time of the last scan.
- [ ] **Device table** with the CLI's columns: IP, MAC, Vendor, Hostname, Source and Details. Columns can be sorted (IP numerically), and a filter box narrows the rows. Private MACs, "this PC" and IP conflicts are clearly marked, for example with an icon or row colour.
- [ ] **Scan in a worker thread.** The window stays responsive during a scan, and **Stop** ends it within a couple of seconds.
- [ ] **Administrator rights.** If the app isn't elevated, relaunch it through UAC as the CLI does. `elevation_params()` in [privileges.py](lan_discovery/privileges.py) hard-codes `-m lan_discovery`, so make the module name a parameter.
- [ ] **Npcap notice.** When Npcap is missing, show a notice in the window with a link to https://npcap.com/ (instead of the console message) and carry on with the `SendARP` fallback.
- [ ] **Auto-rescan** toggle with an interval: the UI version of `--watch`. The DHCP listener keeps running between scans.

### 3. Supporting functionality

- [ ] **Per-user data folder.** When the package is installed with pip, [cache.py](lan_discovery/cache.py) writes `known_devices.json` into `site-packages`. Keep the cache, the settings (last adapter, passes, timeout, rescan interval) and a log file in `%LOCALAPPDATA%\LAN Discovery\` instead (`~/.local/share/lan-discovery/` on Linux). On first run, move an existing `known_devices.json` there from the repo root.
- [ ] **Export** the device list to CSV and JSON from the UI.
- [ ] **Highlight new devices** that aren't in the cache yet. This is the first step towards the alerts in Manage.md Phase 3.
- [ ] **`pyproject.toml`:** require `scapy>=2.6` to match `requirements.txt`, add `PySide6`, and add `lan-discovery` and `lan-discovery-gui` commands under `[project.scripts]`.
- [ ] **Packaging (stretch goal):** a PyInstaller build of the UI with a UAC manifest (`--uac-admin`) and an Npcap check at start-up.

### Done by Friday

- The UI scans the network, shows the device table and can stop a scan without freezing.
- The CLI still works and gives the same results as before.
- `pytest` passes, and README and Manage.md describe the new layout.
- Everything is in a pull request to `main`, with a screenshot of the UI.

## Legal

Run this tool only on networks you own or are authorised to scan.
