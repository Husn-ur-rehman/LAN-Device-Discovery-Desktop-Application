# LAN Device Discovery

A Windows tool that finds the devices on your local network. For each device it reports the **IP address**, **MAC address**, **vendor** and **hostname**, plus extra details (friendly name, model, OS hint) when a device reveals them.

> Status: command-line prototype. The desktop GUI is planned. See [Manage.md](Manage.md) for status, known issues and the roadmap.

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

## Legal

Run this tool only on networks you own or are authorised to scan.
