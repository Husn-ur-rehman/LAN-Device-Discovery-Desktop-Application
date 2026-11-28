import ctypes
import os
import sys
import subprocess


def check_admin():
    """Ensure the script is running with elevated privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def elevation_params(module="lan_discovery", args=None):
    """
    Command line for the elevated copy: run `module` again with -m, the same
    arguments, plus where to continue from. `module` is a parameter so the UI can
    relaunch lan_discovery.gui instead of the CLI.
    """
    args = sys.argv[1:] if args is None else list(args)
    # Drop any --elevated the parent was given, so the child gets exactly one.
    args = [a for a in args if not a.startswith("--elevated")]
    return subprocess.list2cmdline(["-m", module, *args, f"--elevated={os.getcwd()}"])


def relaunch_as_admin(module="lan_discovery", args=None):
    """
    Re-run this script elevated in a new console window. Windows shows the UAC
    approval prompt; returns False if it was declined or failed.
    """
    rc = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, elevation_params(module, args), os.getcwd(), 1)
    return rc > 32  # ShellExecute returns a value <= 32 on error (5 = UAC declined)
