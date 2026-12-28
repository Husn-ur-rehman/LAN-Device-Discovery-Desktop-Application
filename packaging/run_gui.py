"""
PyInstaller entry point for the desktop app.

`lan_discovery/gui/__main__.py` uses relative imports (`from .. import
startup`), which only resolve when the module is *imported* as part of the
`lan_discovery` package, not when it is run directly as a script. PyInstaller
runs its entry-point file as `__main__`, so it is pointed at this tiny
top-level script instead: it imports the real entry point as a module (where
the relative imports work normally) and calls it.
"""
import sys

from lan_discovery.gui.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
