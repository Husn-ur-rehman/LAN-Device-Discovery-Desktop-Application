"""The device table: the CLI's columns, sortable and filterable."""
import ipaddress

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QBrush, QColor

IP, MAC, VENDOR, HOSTNAME, SOURCE, DETAILS = range(6)
HEADERS = ["IP Address", "MAC Address", "Vendor", "Hostname", "Source", "Details"]

# Row tints. Kept pale so they read on both the light and the dark palette.
NEW_DEVICE = QColor(232, 245, 233)     # green: not in the cache before this scan
CONFLICT = QColor(253, 231, 231)       # red: two MACs answering for one IP
THIS_HOST = QColor(234, 240, 250)      # blue: this PC

# Sorting by the raw value rather than the displayed text, so 192.168.1.9
# comes before 192.168.1.10 and "(private MAC)" doesn't reorder the vendors.
SORT_ROLE = Qt.UserRole + 1


def _notes(device):
    """The Details cell: the same annotations the CLI appends."""
    notes = list(device.get("details") or [])
    if device.get("this_host"):
        notes.insert(0, "this PC")
    if device.get("previous_mac"):
        notes.append(f"was {device['previous_mac']}")
    if device.get("conflict"):
        notes.append("IP CONFLICT: also " + ", ".join(device["conflict"]))
    if device.get("is_new"):
        notes.append("new")
    return "; ".join(notes)


class DeviceModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._devices = []

    # ---- Qt model interface ----
    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self._devices)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(HEADERS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return HEADERS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        device = self._devices[index.row()]
        column = index.column()

        if role in (Qt.DisplayRole, Qt.ToolTipRole):
            return self._text(device, column)

        if role == SORT_ROLE:
            if column == IP:
                try:
                    return int(ipaddress.IPv4Address(device["ip"]))
                except ValueError:
                    return 0
            return (self._text(device, column) or "").lower()

        if role == Qt.BackgroundRole:
            if device.get("conflict"):
                return QBrush(CONFLICT)
            if device.get("is_new"):
                return QBrush(NEW_DEVICE)
            if device.get("this_host"):
                return QBrush(THIS_HOST)

        if role == Qt.TextAlignmentRole and column == IP:
            return int(Qt.AlignLeft | Qt.AlignVCenter)
        return None

    @staticmethod
    def _text(device, column):
        if column == IP:
            return device["ip"]
        if column == MAC:
            return device["mac"]
        if column == VENDOR:
            return "(private MAC)" if device.get("private_mac") else (device.get("vendor") or "")
        if column == HOSTNAME:
            return device.get("hostname") or ""
        if column == SOURCE:
            return device.get("source") or ""
        return _notes(device)

    # ---- our own interface ----
    def set_devices(self, devices):
        self.beginResetModel()
        self._devices = list(devices)
        self.endResetModel()

    def devices(self):
        return list(self._devices)

    def device_at(self, row):
        return self._devices[row] if 0 <= row < len(self._devices) else None


class DeviceFilter(QSortFilterProxyModel):
    """Free-text filter across every column, and value-based sorting."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSortRole(SORT_ROLE)
        self.setFilterCaseSensitivity(Qt.CaseInsensitive)
        self._text = ""

    def set_filter_text(self, text):
        self._text = (text or "").strip().lower()
        # invalidate() rather than invalidateFilter(): PySide6 deprecates every
        # invalidate*Filter variant, and this one re-runs the filter and the sort.
        self.invalidate()

    def filterAcceptsRow(self, row, parent):
        if not self._text:
            return True
        model = self.sourceModel()
        for column in range(model.columnCount()):
            value = model.data(model.index(row, column, parent), Qt.DisplayRole)
            if value and self._text in str(value).lower():
                return True
        return False
