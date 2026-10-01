from scapy.all import conf

def is_private_mac(mac):
    """Locally administered bit set: a randomised MAC (iOS/Android/Windows private address)."""
    return bool(int(mac[:2], 16) & 0x02)

def vendor_for(mac):
    if is_private_mac(mac):
        return None
    try:
        vendor = conf.manufdb._get_manuf(mac)
    except Exception:
        return None
    return vendor if vendor and vendor.upper() != mac.upper() else None