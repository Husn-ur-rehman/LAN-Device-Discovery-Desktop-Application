import logging

# Scapy warns at import time when Npcap is missing; cli.main() explains that itself.
logging.getLogger("scapy.loading").setLevel(logging.ERROR)