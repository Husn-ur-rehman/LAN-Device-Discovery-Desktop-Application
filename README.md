# LAN Device Discovery

A Windows tool that finds the devices on your local network. For each device it reports the **IP address**, **MAC address**, **vendor** and **hostname**, plus extra details (friendly name, model, OS hint) when a device reveals them.

> Status: working command-line scanner and desktop app. See [Manage.md](Manage.md) for
> status, known issues and the roadmap, [CHANGELOG.md](CHANGELOG.md) for what has changed,
> and [Documentation/Weekly Tasks.md](Documentation/Weekly%20Tasks.md) for the current work.

## How it works

1. **Adapter and subnet detection** (`get_local_network`): uses the adapter that carries the default route, or the one you name with `--iface`. Virtual adapters such as *Wi-Fi Direct* are skipped. The netmask and gateway come from that adapter's own route. Subnets larger than a /20 are limited to the local /24 unless you pass `--force-range`.
2. **Device discovery** (`scan_network`):
   - A broadcast ARP sweep, repeated up to `--passes` times for addresses that haven't answered yet.
   - Unicast ARP to devices seen before (from the OS ARP cache and `known_devices.json`). Wi-Fi retries unicast frames but not broadcasts.
   - Passive ARP capture during the scan, which catches devices that talk but missed the sweep.
3. **Hostname resolution** (`lan_discovery/resolvers/`): the resolvers run concurrently, and each one sends a single batch covering every IP.

   | Resolver | Good for |
   |---|---|
   | mDNS reverse PTR + DNS-SD service browsing | Apple devices, Linux, Chromecast/Android TV, printers, HomeKit |
   | NetBIOS node status | Windows PCs |
   | LLMNR (unicast) | Windows PCs |
   | Reverse DNS sent to the gateway | **Phones**: most routers register the hostname clients send in DHCP |
   | SSDP / UPnP | Friendly names for TVs, media boxes, NAS, smart-home devices |
   | OS reverse DNS | Last resort, for anything still unresolved |

4. **Passive DHCP** (`lan_discovery/dhcp.py`): records the hostname, vendor class and fingerprint that clients announce whenever they join or renew.
5. **Known-device cache** (`known_devices.json`): remembers hostnames across runs, so a device that stays quiet this time still gets a name.

When several sources answer, the hostname is taken in this order: mDNS → NetBIOS → DHCP → LLMNR → gateway DNS → OS rDNS → SSDP/mDNS friendly name → cache. The **Source** column shows which one won.

## Private (randomised) MAC addresses

Phones and recent Windows versions use a random MAC per Wi-Fi network. The real MAC cannot be recovered, so the tool:

- flags these devices as `(private MAC)` and skips the vendor lookup for them;
- identifies them by hostname instead. When a new private MAC reports the same hostname as an older one, the table shows `was <old MAC>` and the cache keeps its first-seen date.

## Project layout

| Module | Purpose |
|---|---|
| `lan_discovery/__main__.py` | CLI entry point, so `python -m lan_discovery` works |
| `lan_discovery/cli.py` | Argument parsing, the console table and the scan loop |
| `lan_discovery/startup.py` | Start-up steps shared by the CLI and the UI: admin check, UAC relaunch, Npcap check, DHCP listener |
| `lan_discovery/network.py` | Adapter selection, subnet detection, `list_adapters()` |
| `lan_discovery/arp.py` | Broadcast and unicast ARP sweeps, passive capture, OS neighbour cache, `SendARP` fallback |
| `lan_discovery/scanner.py` | Ties discovery and resolution together; progress callback and cancel flag |
| `lan_discovery/resolvers/` | mDNS, NetBIOS, LLMNR, gateway DNS, SSDP and rDNS resolvers |
| `lan_discovery/dhcp.py` | Background DHCP sniffer with OS hints |
| `lan_discovery/cache.py` | The known-device cache |
| `lan_discovery/mac.py` | Private-MAC detection and vendor lookup |
| `lan_discovery/privileges.py` | Admin detection and the UAC relaunch |
| `lan_discovery/paths.py` | The per-user data folder for the cache, settings and log |
| `lan_discovery/gui/` | The PySide6 desktop app (`window.py`, `model.py`, `worker.py`, `export.py`, `settings.py`) |
| `tests/` | pytest suite; needs no admin rights and no network |
| `pyproject.toml` | Packaging, dependencies and the console/GUI commands |
| `requirements.txt` | Python dependencies |
| `packaging/` | The PyInstaller spec and launcher that build `dist/lan-discovery-gui.exe` (see [Packaging](#packaging)) |

Nothing writable lives next to the code. The cache, the UI settings and the log
file are kept in a per-user data folder instead:

| Platform | Location |
|---|---|
| Windows | `%LOCALAPPDATA%\LAN Discovery\` |
| macOS | `~/Library/Application Support/lan-discovery/` |
| Linux | `$XDG_DATA_HOME/lan-discovery/`, or `~/.local/share/lan-discovery/` |

A `known_devices.json` left in the repo root by an earlier version is moved
there the first time you run either front end.

## Requirements

- Windows 10/11 (Linux works too when run as root)
- Python 3.9+
- `pip install -r requirements.txt`, or `pip install .` to install the commands
- PySide6, for the desktop app only (installed by `pip install .`)
- [Npcap](https://npcap.com/), with *WinPcap API-compatible mode* enabled. **Recommended, but optional:** without it the script falls back to Windows' built-in ARP (`SendARP`). That still finds devices and hostnames, but it is slower and has no passive capture or DHCP hostnames.

On the first run, Windows Firewall may ask whether Python can accept connections. **Allow it on private networks**, otherwise the mDNS, NetBIOS and SSDP replies are blocked.

## Usage

Run either front end from any PowerShell or CMD window; you don't need to open it
as Administrator. Scanning needs raw network access, so if the process isn't
elevated, Windows shows the admin approval (UAC) prompt. For the CLI, clicking
**Yes** runs the scan in a new Administrator window, which stays open until you
press Enter. Clicking **No** exits.

Run the commands below from the repo root. After `pip install .` you can use
`lan-discovery` and `lan-discovery-gui` from anywhere instead.

### Desktop app

```powershell
python -m lan_discovery.gui              # open the window
```

Pick an adapter, press **Scan**, and the device table fills in. **Stop** ends a
scan within a couple of seconds. The filter box narrows the rows, the column
headers sort (the IP column numerically), and **File > Export** writes the list
to CSV or JSON. *Rescan every N s* is the UI's version of `--watch`. Rows are
tinted when a device is new, when this PC is listed, and when two MACs answer
for one IP. Your adapter, passes, timeout, listen window and rescan interval are
remembered between runs.

### Command line

```powershell
python -m lan_discovery                      # one scan on the default adapter
python -m lan_discovery --list-adapters      # show the adapters that can be scanned
python -m lan_discovery --iface "Wi-Fi"      # pick an adapter by name or description
python -m lan_discovery --passes 4 --listen 20   # slower, more thorough (sleepy phones and IoT devices)
python -m lan_discovery --watch 60           # rescan every minute; DHCP keeps listening in between
python -m lan_discovery --json devices.json  # also save the results as JSON
python -m lan_discovery -v                   # verbose logging
```

| Option | Default | Meaning |
|---|---|---|
| `--iface NAME` | default-route adapter | Adapter name or description to scan on |
| `--list-adapters` | off | Print the adapters that can be scanned, then exit (needs no elevation) |
| `--passes N` | 3 | Broadcast ARP passes |
| `--timeout S` | 2 | Seconds to wait for replies per pass |
| `--listen S` | 0 | Extra seconds of passive ARP listening after the sweep |
| `--watch S` | off | Rescan every S seconds |
| `--json FILE` | off | Write the results to a JSON file |
| `--no-cache` | off | Don't read or write `known_devices.json` |
| `--force-range` | off | Allow sweeping subnets larger than 4094 hosts |

### Packaging

To hand someone a desktop build that doesn't need Python installed:

```powershell
pip install pyinstaller
pyinstaller packaging/lan-discovery-gui.spec --distpath dist --workpath build/pyinstaller
```

This produces `dist/lan-discovery-gui.exe`: a single-file, windowed build with
a UAC manifest baked in, so Windows asks for administrator approval itself
before the process starts (`check_privileges()` then finds it is already
elevated and skips its own relaunch). Npcap isn't bundled: without it the
build still runs, falling back to `SendARP` and showing the same notice the
unpackaged app does.

## Tips for finding every device

- **Use `--watch`** for a few minutes, or run the scan when devices join the network. DHCP hostnames only appear when a device joins or renews its lease.
- **Wake phones up** (unlock the screen) before scanning. In power-save mode they answer ARP late or not at all.
- **Guest networks and "AP/client isolation"** hide devices from each other. No scanner can see through that.
- Some devices never reveal a name, for example an Android phone with a private MAC on a router that doesn't register DHCP names. These show `Unknown`, with whatever OS hint DHCP gave.

## Legal

Run this tool only on networks you own or are authorised to scan.
