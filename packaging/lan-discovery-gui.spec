# -*- mode: python ; coding: utf-8 -*-
#
# Builds a single-file lan-discovery-gui.exe with a UAC manifest, so Windows
# shows the elevation prompt itself before the process starts, instead of the
# app relaunching itself through privileges.relaunch_as_admin().
#
# Build from the repo root:
#   pip install pyinstaller
#   pyinstaller packaging/lan-discovery-gui.spec --distpath dist --workpath build/pyinstaller
#
# The result is dist/lan-discovery-gui.exe. Npcap is not bundled: the app
# still runs without it (startup.npcap_available() / npcap_notice() fall back
# to Windows' SendARP and tell the user why in the window), so no installer
# logic is needed here for it.

import os
import sys

block_cipher = None

# Run with --distpath/--workpath set explicitly (see above), so this does not
# depend on the current working directory when PyInstaller resolves it.
repo_root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(SPEC)), ".."))
sys.path.insert(0, repo_root)

a = Analysis(
    ["run_gui.py"],
    pathex=[repo_root],
    binaries=[],
    datas=[],
    # scapy picks its protocol layers up dynamically; the bundled hook from
    # pyinstaller-hooks-contrib covers scapy.all, but the gateway-DNS and
    # mDNS resolvers also reach into scapy.layers.dns directly, so make sure
    # it comes along even if the hook changes.
    hiddenimports=["scapy.layers.dns", "scapy.layers.inet", "scapy.layers.l2"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    cipher=block_cipher,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="lan-discovery-gui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,          # no console window behind the Qt window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,         # embeds the requireAdministrator manifest
    version=None,
)
