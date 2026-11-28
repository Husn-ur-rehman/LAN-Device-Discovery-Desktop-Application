"""The per-user data folder, the legacy-cache migration and the cache itself."""
import json
import os

from lan_discovery import paths
from lan_discovery.cache import load_cache, save_cache, update_cache


def test_data_dir_is_created(data_dir):
    path = paths.data_dir()
    assert os.path.isdir(path)


def test_data_dir_is_not_inside_the_package(data_dir):
    """The bug this replaced: the cache was written next to the code, i.e. site-packages."""
    package = os.path.dirname(os.path.abspath(paths.__file__))
    assert not os.path.abspath(paths.cache_path()).startswith(package)


def test_cache_settings_and_log_are_separate_files(data_dir):
    names = {paths.cache_path(), paths.settings_path(), paths.log_path()}
    assert len(names) == 3


def test_data_dir_falls_back_when_it_cannot_be_created(data_dir, monkeypatch):
    def boom(*a, **k):
        raise OSError("read-only")
    monkeypatch.setattr(paths.os, "makedirs", boom)
    assert paths.data_dir() == os.getcwd()


def test_migrate_moves_a_legacy_cache(data_dir, monkeypatch, tmp_path):
    legacy_dir = tmp_path / "repo"
    legacy_dir.mkdir()
    legacy = legacy_dir / paths.CACHE_NAME
    legacy.write_text(json.dumps({"AA:BB:CC:DD:EE:01": {"hostname": "old"}}), encoding="utf-8")
    monkeypatch.setattr(paths, "_LEGACY_DIR", str(legacy_dir))

    assert paths.migrate_legacy_cache() is True
    assert not legacy.exists()
    assert load_cache()["AA:BB:CC:DD:EE:01"]["hostname"] == "old"


def test_migrate_is_a_no_op_second_time(data_dir, monkeypatch, tmp_path):
    legacy_dir = tmp_path / "repo"
    legacy_dir.mkdir()
    monkeypatch.setattr(paths, "_LEGACY_DIR", str(legacy_dir))
    assert paths.migrate_legacy_cache() is False


def test_migrate_does_not_overwrite_an_existing_cache(data_dir, monkeypatch, tmp_path):
    legacy_dir = tmp_path / "repo"
    legacy_dir.mkdir()
    (legacy_dir / paths.CACHE_NAME).write_text('{"old": {}}', encoding="utf-8")
    monkeypatch.setattr(paths, "_LEGACY_DIR", str(legacy_dir))
    save_cache({"new": {}})

    assert paths.migrate_legacy_cache() is False
    assert "new" in load_cache()


def test_load_cache_tolerates_missing_and_corrupt_files(data_dir):
    assert load_cache() == {}
    with open(paths.cache_path(), "w", encoding="utf-8") as f:
        f.write("{not json")
    assert load_cache() == {}
    with open(paths.cache_path(), "w", encoding="utf-8") as f:
        f.write("[1, 2, 3]")  # valid JSON, wrong shape
    assert load_cache() == {}


def test_save_then_load_round_trip(data_dir):
    save_cache({"AA:BB:CC:DD:EE:01": {"hostname": "box", "first_seen": 1}})
    assert load_cache()["AA:BB:CC:DD:EE:01"]["hostname"] == "box"


def test_save_cache_leaves_no_temp_file(data_dir):
    save_cache({"AA:BB:CC:DD:EE:01": {}})
    assert not os.path.exists(paths.cache_path() + ".tmp")


def test_update_cache_records_last_ip_and_hostname(data_dir, device, monkeypatch):
    monkeypatch.setattr("lan_discovery.cache.snapshot_records", lambda: {})
    cache = update_cache({}, [device()])
    rec = cache["AA:BB:CC:DD:EE:02"]
    assert rec["last_ip"] == "192.168.1.20"
    assert rec["hostname"] == "host-a"
    assert rec["source"] == "mdns"


def test_update_cache_does_not_store_a_hostname_it_read_from_the_cache(data_dir, device, monkeypatch):
    """source == 'cache' means we learned nothing new, so it must not be rewritten."""
    monkeypatch.setattr("lan_discovery.cache.snapshot_records", lambda: {})
    cache = update_cache({}, [device(source="cache", hostname="stale")])
    assert "hostname" not in cache["AA:BB:CC:DD:EE:02"]


def test_update_cache_carries_first_seen_across_a_rotated_private_mac(data_dir, device, monkeypatch):
    monkeypatch.setattr("lan_discovery.cache.snapshot_records", lambda: {})
    old = "AA:BB:CC:DD:EE:99"
    cache = {old: {"first_seen": 1234, "hostname": "phone"}}
    cache = update_cache(cache, [device(mac="AA:BB:CC:DD:EE:02", private_mac=True,
                                        hostname="phone", previous_mac=old)])
    assert cache["AA:BB:CC:DD:EE:02"]["first_seen"] == 1234
    assert cache["AA:BB:CC:DD:EE:02"]["previous_mac"] == old
