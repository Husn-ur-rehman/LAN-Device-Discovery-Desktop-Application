"""The shared start-up path and the elevation command line."""
import os

from lan_discovery import privileges, startup


# ---------- elevation command line ----------
def test_elevation_params_defaults_to_the_cli_module():
    assert "-m lan_discovery " in privileges.elevation_params(args=[])


def test_elevation_params_can_target_the_gui():
    """The bug this fixes: a relaunched UI used to come back as the CLI."""
    line = privileges.elevation_params("lan_discovery.gui", args=[])
    assert "-m lan_discovery.gui" in line


def test_elevation_params_keeps_the_original_arguments():
    line = privileges.elevation_params("lan_discovery", ["--passes", "4", "--listen", "20"])
    assert "--passes 4" in line and "--listen 20" in line


def test_elevation_params_passes_the_working_directory():
    line = privileges.elevation_params("lan_discovery", args=[])
    assert f"--elevated={os.getcwd()}" in line


def test_elevation_params_does_not_stack_up_elevated_flags():
    """A relaunched copy must be given exactly one --elevated, not two."""
    line = privileges.elevation_params("lan_discovery", ["--elevated=C:\\old", "--passes", "2"])
    assert line.count("--elevated") == 1
    assert "C:\\old" not in line


# ---------- privilege check ----------
def test_already_elevated_returns_ok(monkeypatch):
    monkeypatch.setattr(startup, "check_admin", lambda: True)
    assert startup.check_privileges() == startup.OK


def test_elevated_copy_returns_to_the_original_directory(monkeypatch, tmp_path):
    monkeypatch.setattr(startup, "check_admin", lambda: True)
    seen = {}
    monkeypatch.setattr(startup.os, "chdir", lambda p: seen.setdefault("dir", p))
    assert startup.check_privileges(elevated=str(tmp_path)) == startup.OK
    assert seen["dir"] == str(tmp_path)


def test_a_bad_elevated_directory_does_not_stop_startup(monkeypatch):
    monkeypatch.setattr(startup, "check_admin", lambda: True)

    def boom(_p):
        raise OSError("gone")
    monkeypatch.setattr(startup.os, "chdir", boom)
    assert startup.check_privileges(elevated="C:\\nope") == startup.OK


def test_relaunch_is_requested_when_not_elevated_on_windows(monkeypatch):
    monkeypatch.setattr(startup, "check_admin", lambda: False)
    monkeypatch.setattr(startup.os, "name", "nt")
    monkeypatch.setattr(startup, "relaunch_as_admin", lambda module: True)
    assert startup.check_privileges() == startup.RELAUNCHED


def test_declined_uac_is_reported(monkeypatch):
    monkeypatch.setattr(startup, "check_admin", lambda: False)
    monkeypatch.setattr(startup.os, "name", "nt")
    monkeypatch.setattr(startup, "relaunch_as_admin", lambda module: False)
    assert startup.check_privileges() == startup.DECLINED


def test_relaunch_targets_the_module_it_was_given(monkeypatch):
    monkeypatch.setattr(startup, "check_admin", lambda: False)
    monkeypatch.setattr(startup.os, "name", "nt")
    seen = {}
    monkeypatch.setattr(startup, "relaunch_as_admin",
                        lambda module: seen.setdefault("module", module) or True)
    startup.check_privileges(module="lan_discovery.gui")
    assert seen["module"] == "lan_discovery.gui"


def test_posix_without_root_is_unsupported(monkeypatch):
    monkeypatch.setattr(startup, "check_admin", lambda: False)
    monkeypatch.setattr(startup.os, "name", "posix")
    assert startup.check_privileges() == startup.UNSUPPORTED


def test_an_already_relaunched_copy_does_not_ask_again(monkeypatch):
    """Without this guard a declined prompt could loop."""
    monkeypatch.setattr(startup, "check_admin", lambda: False)
    monkeypatch.setattr(startup.os, "name", "nt")
    assert startup.check_privileges(elevated="C:\\somewhere") == startup.UNSUPPORTED


# ---------- Npcap ----------
def test_npcap_is_not_required_off_windows(monkeypatch):
    monkeypatch.setattr(startup.os, "name", "posix")
    assert startup.npcap_available() is True


def test_npcap_notice_names_the_install_page():
    assert startup.NPCAP_URL in startup.npcap_notice()


# ---------- session ----------
def test_begin_session_loads_the_cache_and_starts_the_listener(monkeypatch, net, data_dir):
    calls = {}
    monkeypatch.setattr(startup, "get_local_network", lambda adapter, force_range: net)
    monkeypatch.setattr(startup, "npcap_available", lambda: True)
    monkeypatch.setattr(startup, "start_dhcp_listener",
                        lambda iface: calls.setdefault("iface", iface))
    monkeypatch.setattr(startup, "load_cache", lambda: {"AA": {}})

    session = startup.begin_session()
    assert session.net is net
    assert session.use_pcap is True
    assert session.cache == {"AA": {}}
    assert "iface" in calls


def test_begin_session_skips_the_cache_when_asked(monkeypatch, net, data_dir):
    monkeypatch.setattr(startup, "get_local_network", lambda adapter, force_range: net)
    monkeypatch.setattr(startup, "npcap_available", lambda: True)
    monkeypatch.setattr(startup, "start_dhcp_listener", lambda iface: None)
    assert startup.begin_session(use_cache=False).cache == {}


def test_begin_session_does_not_start_a_second_listener(monkeypatch, net, data_dir):
    """The UI re-detects the network when the adapter changes; the listener already runs."""
    started = []
    monkeypatch.setattr(startup, "get_local_network", lambda adapter, force_range: net)
    monkeypatch.setattr(startup, "npcap_available", lambda: True)
    monkeypatch.setattr(startup, "start_dhcp_listener", lambda iface: started.append(iface))
    startup.begin_session(start_dhcp=False)
    assert started == []


def test_begin_session_does_not_start_the_listener_without_npcap(monkeypatch, net, data_dir):
    started = []
    monkeypatch.setattr(startup, "get_local_network", lambda adapter, force_range: net)
    monkeypatch.setattr(startup, "npcap_available", lambda: False)
    monkeypatch.setattr(startup, "start_dhcp_listener", lambda iface: started.append(iface))
    session = startup.begin_session()
    assert session.use_pcap is False
    assert started == []
