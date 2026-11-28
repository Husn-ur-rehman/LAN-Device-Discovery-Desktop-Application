"""The window's settings, kept in the per-user data folder as plain JSON."""
import json
import logging
import os

from ..paths import settings_path

log = logging.getLogger("lan_discovery")

DEFAULTS = {
    "adapter": "",          # "" means the default-route adapter
    "passes": 3,
    "timeout": 2.0,
    "listen": 0.0,
    "rescan_interval": 300,  # seconds
    "auto_rescan": False,
}


def load_settings(path=None):
    """The saved settings, with anything missing or malformed filled from DEFAULTS."""
    path = path or settings_path()
    settings = dict(DEFAULTS)
    try:
        with open(path, encoding="utf-8") as f:
            saved = json.load(f)
    except (OSError, ValueError):
        return settings
    if not isinstance(saved, dict):
        return settings
    for key, default in DEFAULTS.items():
        value = saved.get(key, default)
        # A hand-edited file shouldn't be able to stop the app starting.
        if isinstance(default, bool):
            settings[key] = bool(value)
        elif isinstance(default, int) and not isinstance(value, bool):
            try:
                settings[key] = int(value)
            except (TypeError, ValueError):
                pass
        elif isinstance(default, float):
            try:
                settings[key] = float(value)
            except (TypeError, ValueError):
                pass
        elif isinstance(default, str):
            settings[key] = str(value)
    return settings


def save_settings(settings, path=None):
    path = path or settings_path()
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(settings, f, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except OSError:
        log.warning("Could not save %s", path, exc_info=True)
