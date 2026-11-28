"""The table model, the filter, export and the settings file. All offscreen."""
import json

import pytest

pytest.importorskip("PySide6")

from PySide6.QtCore import Qt

from lan_discovery.gui.export import COLUMNS, write_csv, write_json
from lan_discovery.gui.model import DeviceFilter, DeviceModel, HEADERS, SORT_ROLE, _notes
from lan_discovery.gui.settings import DEFAULTS, load_settings, save_settings


@pytest.fixture
def devices():
    return [
        {"ip": "192.168.1.100", "mac": "AA:BB:CC:DD:EE:03", "vendor": "Router Co",
         "hostname": "gateway", "source": "mdns", "details": [], "private_mac": False,
         "this_host": False, "conflict": ["AA:BB:CC:DD:EE:04"], "previous_mac": None,
         "is_new": False},
        {"ip": "192.168.1.9", "mac": "AA:BB:CC:DD:EE:02", "vendor": None,
         "hostname": "phone", "source": "dns", "details": ["Android"],
         "private_mac": True, "this_host": False, "conflict": [],
         "previous_mac": "AA:BB:CC:DD:EE:99", "is_new": True},
        {"ip": "192.168.1.10", "mac": "AA:BB:CC:DD:EE:01", "vendor": "Acme",
         "hostname": "desktop", "source": "netbios", "details": [],
         "private_mac": False, "this_host": True, "conflict": [], "previous_mac": None,
         "is_new": False},
    ]


@pytest.fixture
def model(qapp, devices):
    m = DeviceModel()
    m.set_devices(devices)
    return m


@pytest.fixture
def proxy(qapp, model):
    p = DeviceFilter()
    p.setSourceModel(model)
    return p


# ---------- model ----------
def test_model_shape(model):
    assert model.rowCount() == 3
    assert model.columnCount() == len(HEADERS)


def test_headers_match_the_cli_columns(model):
    assert HEADERS == ["IP Address", "MAC Address", "Vendor", "Hostname", "Source", "Details"]


def test_private_mac_is_shown_instead_of_a_vendor(model):
    row = next(r for r in range(3) if model.data(model.index(r, 1)) == "AA:BB:CC:DD:EE:02")
    assert model.data(model.index(row, 2)) == "(private MAC)"


def test_missing_vendor_renders_as_empty_not_none(model):
    for row in range(3):
        assert model.data(model.index(row, 2)) is not None


def test_ip_sorts_numerically(proxy):
    """The point of SORT_ROLE: as text, .100 would sort before .9."""
    proxy.sort(0, Qt.AscendingOrder)
    assert [proxy.data(proxy.index(r, 0)) for r in range(3)] == \
        ["192.168.1.9", "192.168.1.10", "192.168.1.100"]


def test_ip_sort_role_is_an_integer(model):
    assert isinstance(model.data(model.index(0, 0), SORT_ROLE), int)


def test_other_columns_sort_case_insensitively(model):
    assert model.data(model.index(0, 3), SORT_ROLE) == \
        model.data(model.index(0, 3), Qt.DisplayRole).lower()


def test_conflict_row_is_tinted(model):
    row = next(r for r in range(3) if model.data(model.index(r, 0)) == "192.168.1.100")
    assert model.data(model.index(row, 0), Qt.BackgroundRole) is not None


def test_new_device_row_is_tinted(model):
    row = next(r for r in range(3) if model.data(model.index(r, 0)) == "192.168.1.9")
    assert model.data(model.index(row, 0), Qt.BackgroundRole) is not None


def test_device_at_is_bounds_safe(model):
    assert model.device_at(0) is not None
    assert model.device_at(99) is None
    assert model.device_at(-1) is None


def test_set_devices_replaces_the_previous_rows(model):
    model.set_devices([])
    assert model.rowCount() == 0


# ---------- notes column ----------
def test_notes_marks_this_pc_first():
    assert _notes({"this_host": True, "details": ["x"]}).startswith("this PC")


def test_notes_shows_a_rotated_mac():
    assert "was AA:BB:CC:DD:EE:99" in _notes({"previous_mac": "AA:BB:CC:DD:EE:99"})


def test_notes_shows_an_ip_conflict():
    assert "IP CONFLICT" in _notes({"conflict": ["AA:BB:CC:DD:EE:04"]})


def test_notes_marks_a_new_device():
    assert _notes({"is_new": True}).endswith("new")


def test_notes_is_empty_for_an_unremarkable_device():
    assert _notes({}) == ""


# ---------- filter ----------
def test_filter_narrows_the_rows(proxy):
    proxy.set_filter_text("phone")
    assert proxy.rowCount() == 1


def test_filter_matches_any_column(proxy):
    proxy.set_filter_text("Router Co")
    assert proxy.rowCount() == 1
    proxy.set_filter_text("192.168.1.9")
    assert proxy.rowCount() == 1


def test_filter_is_case_insensitive(proxy):
    proxy.set_filter_text("PHONE")
    assert proxy.rowCount() == 1


def test_clearing_the_filter_restores_every_row(proxy):
    proxy.set_filter_text("phone")
    proxy.set_filter_text("")
    assert proxy.rowCount() == 3


def test_filter_ignores_surrounding_whitespace(proxy):
    proxy.set_filter_text("  phone  ")
    assert proxy.rowCount() == 1


def test_filter_with_no_match_shows_nothing(proxy):
    proxy.set_filter_text("zzzznope")
    assert proxy.rowCount() == 0


# ---------- export ----------
def test_csv_has_a_header_and_one_row_per_device(tmp_path, devices):
    path = tmp_path / "d.csv"
    write_csv(str(path), devices)
    lines = path.read_text(encoding="utf-8-sig").strip().splitlines()
    assert lines[0].split(",") == COLUMNS
    assert len(lines) == 4


def test_csv_starts_with_a_bom_so_excel_reads_utf8(tmp_path, devices):
    path = tmp_path / "d.csv"
    write_csv(str(path), devices)
    assert path.read_bytes().startswith(b"\xef\xbb\xbf")


def test_csv_flattens_lists_and_booleans(tmp_path, devices):
    path = tmp_path / "d.csv"
    write_csv(str(path), devices)
    text = path.read_text(encoding="utf-8-sig")
    assert "AA:BB:CC:DD:EE:04" in text   # the conflict list
    assert "yes" in text                  # a True flag


def test_json_round_trips(tmp_path, devices):
    path = tmp_path / "d.json"
    write_json(str(path), devices)
    assert json.loads(path.read_text(encoding="utf-8")) == json.loads(json.dumps(devices))


def test_export_handles_an_empty_list(tmp_path):
    write_csv(str(tmp_path / "e.csv"), [])
    write_json(str(tmp_path / "e.json"), [])


# ---------- settings ----------
def test_settings_default_when_no_file_exists(data_dir):
    assert load_settings() == DEFAULTS


def test_settings_round_trip(data_dir):
    save_settings({**DEFAULTS, "passes": 5, "auto_rescan": True})
    loaded = load_settings()
    assert loaded["passes"] == 5
    assert loaded["auto_rescan"] is True


def test_corrupt_settings_fall_back_to_defaults(data_dir):
    from lan_discovery.paths import settings_path
    with open(settings_path(), "w", encoding="utf-8") as f:
        f.write("{not json")
    assert load_settings() == DEFAULTS


def test_settings_of_the_wrong_shape_fall_back(data_dir):
    from lan_discovery.paths import settings_path
    with open(settings_path(), "w", encoding="utf-8") as f:
        json.dump(["not", "a", "dict"], f)
    assert load_settings() == DEFAULTS


def test_a_hand_edited_value_of_the_wrong_type_does_not_break_startup(data_dir):
    """The settings file is plain JSON a user can edit, so it must be coerced."""
    from lan_discovery.paths import settings_path
    with open(settings_path(), "w", encoding="utf-8") as f:
        json.dump({"passes": "not a number", "timeout": "nope", "auto_rescan": "yes"}, f)
    loaded = load_settings()
    assert loaded["passes"] == DEFAULTS["passes"]
    assert loaded["timeout"] == DEFAULTS["timeout"]
    assert loaded["auto_rescan"] is True


def test_a_partial_settings_file_is_filled_in(data_dir):
    from lan_discovery.paths import settings_path
    with open(settings_path(), "w", encoding="utf-8") as f:
        json.dump({"passes": 7}, f)
    loaded = load_settings()
    assert loaded["passes"] == 7
    assert loaded["rescan_interval"] == DEFAULTS["rescan_interval"]


def test_numeric_strings_are_accepted(data_dir):
    from lan_discovery.paths import settings_path
    with open(settings_path(), "w", encoding="utf-8") as f:
        json.dump({"passes": "4", "timeout": "1.5"}, f)
    loaded = load_settings()
    assert loaded["passes"] == 4
    assert loaded["timeout"] == 1.5
