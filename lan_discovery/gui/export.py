"""Writing the device list out as CSV or JSON."""
import csv
import json

# The same columns the table shows, flattened for a spreadsheet.
COLUMNS = ["ip", "mac", "vendor", "hostname", "source", "details",
           "private_mac", "this_host", "previous_mac", "conflict", "is_new"]


def _flat(device):
    row = {}
    for key in COLUMNS:
        value = device.get(key)
        if isinstance(value, (list, tuple)):
            value = "; ".join(str(v) for v in value)
        elif isinstance(value, bool):
            value = "yes" if value else ""
        row[key] = "" if value is None else value
    return row


def write_csv(path, devices):
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        # utf-8-sig: Excel reads UTF-8 as the local codepage without the BOM.
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        for device in devices:
            writer.writerow(_flat(device))


def write_json(path, devices):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(devices, f, indent=2, sort_keys=True)
