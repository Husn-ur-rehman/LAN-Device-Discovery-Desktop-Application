import ctypes
import os
import sys
import subprocess


#privileges
def check_admin():
    """Ensure the script is running with elevated privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0

#privileges
def elevation_params():
    """Command line for the elevated copy: same script and arguments, plus where to continue from."""
    script = os.path.abspath(sys.argv[0])
    return subprocess.list2cmdline([script, *sys.argv[1:], f"--elevated={os.getcwd()}"])

#privileges
def relaunch_as_admin():
    """
    Re-run this script elevated in a new console window. Windows shows the UAC
    approval prompt; returns False if it was declined or failed.
    """
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, elevation_params(), os.getcwd(), 1)
    return rc > 32  # ShellExecute returns a value <= 32 on error (5 = UAC declined)
