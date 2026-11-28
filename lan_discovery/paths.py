"""
Where the app keeps its data.

Installed with pip, the package lives in site-packages, which is read-only on
many systems and wiped on upgrade, so nothing writable belongs next to the code.
The cache, the settings and the log file go in a per-user data folder instead.
"""
import logging
import os
import shutil
import sys

log = logging.getLogger("lan_discovery")

APP_NAME = "LAN Discovery"
CACHE_NAME = "known_devices.json"
SETTINGS_NAME = "settings.json"
LOG_NAME = "lan-discovery.log"

# The repo root, where the CLI used to write known_devices.json.
_LEGACY_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def data_dir():
    """The per-user data folder, created if it doesn't exist yet."""
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        path = os.path.join(base, APP_NAME)
    elif sys.platform == "darwin":
        path = os.path.expanduser("~/Library/Application Support/lan-discovery")
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
        path = os.path.join(base, "lan-discovery")
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        log.warning("Could not create %s; falling back to the working directory", path, exc_info=True)
        return os.getcwd()
    return path


def data_file(name):
    return os.path.join(data_dir(), name)


def cache_path():
    return data_file(CACHE_NAME)


def settings_path():
    return data_file(SETTINGS_NAME)


def log_path():
    return data_file(LOG_NAME)


def migrate_legacy_cache():
    """
    Move a known_devices.json left in the repo root by an earlier version into the
    data folder. Runs once: afterwards the old file is gone. Returns True if it moved.
    """
    old = os.path.join(_LEGACY_DIR, CACHE_NAME)
    new = cache_path()
    if not os.path.isfile(old) or os.path.abspath(old) == os.path.abspath(new):
        return False
    if os.path.exists(new):
        return False  # the new location wins; leave the old file for the user to delete
    try:
        shutil.move(old, new)
    except OSError:
        log.warning("Could not move %s to %s", old, new, exc_info=True)
        return False
    log.info("Moved %s to %s", old, new)
    return True
