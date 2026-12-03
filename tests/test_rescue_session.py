import sys
from importlib import import_module
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, sentinel

import pytest

from ciphrakey import CiphraKey, CiphraKeyInvalidStateError, CiphraKeyNotFoundError
from ciphrakey.CiphraKey import ConnectionType, ConnectTimeout, RESCUE_SELECT_APDU, connect_with_timeout


SERIAL_A = 0x0123456789ABCDEF
SERIAL_B = 0xFEDCBA9876543210


def identity_response(serial):
    return (list(bytes.fromhex("01020802") + serial.to_bytes(8, "big")), 0x90, 0)


@pytest.fixture
def pcsc(monkeypatch):
    readers = []
    monitor = Mock()
    monkeypatch.setitem(sys.modules, "smartcard.Exceptions",
                        SimpleNamespace(NoCardException=type("NoCardException", (Exception,), {})))
    monkeypatch.setitem(sys.modules, "smartcard.scard", SimpleNamespace(SCARD_LEAVE_CARD=0))
    monkeypatch.setitem(sys.modules, "smartcard.System", SimpleNamespace(readers=lambda: readers))
    monkeypatch.setitem(sys.modules, "smartcard.CardMonitoring",
                        SimpleNamespace(CardMonitor=lambda: monitor, CardObserver=object))

    def add_reader(serial=None):
        name = f"Reader {len(readers)}"
        card = Mock()
        card.getReader.return_value = name
        card.transmit.return_value = identity_response(serial) if serial else ([], 0x6A, 0x82)
        readers.append(Mock(createConnection=Mock(return_value=card)))
        return card

    return add_reader, monitor


def test_serial_selects_rescue_card_and_releases_other_readers(pcsc):
    add_reader, monitor = pcsc
    foreign = add_reader()
    selected = add_reader(SERIAL_A)
    other = add_reader(SERIAL_B)

    key = CiphraKey(serial_number="0123456789abcdef")
    try:
        assert key.device is selected
        assert key.serial_number == SERIAL_A
        assert key.connection_type == ConnectionType.SMARTCARD
        for connection in (foreign, selected, other):
            connection.connect.assert_called_once_with(disposition=0)
            connection.transmit.assert_called_once_with(list(RESCUE_SELECT_APDU))
        foreign.release.assert_called_once()
        other.release.assert_called_once()
        selected.release.assert_not_called()
    finally:
        key.close()
    monitor.deleteObserver.assert_called_once_with(monitor.addObserver.call_args.args[0])


@pytest.mark.parametrize("requested", [None, SERIAL_A])
def test_pcsc_rejects_multiple_matching_keys(pcsc, requested):
    add_reader, monitor = pcsc
    first = add_reader(SERIAL_A)
    second = add_reader(SERIAL_B if requested is None else SERIAL_A)

    with pytest.raises(CiphraKeyInvalidStateError, match="Multiple CiphraKeys"):
        CiphraKey(serial_number=requested)

    first.release.assert_called_once()
    second.release.assert_called_once()
    monitor.addObserver.assert_not_called()


def test_explicit_slot_has_no_fallback(pcsc):
    add_reader, _ = pcsc
    foreign = add_reader()
    selected = add_reader(SERIAL_A)

    with pytest.raises(CiphraKeyNotFoundError):
        CiphraKey(slot=0)

    foreign.release.assert_called_once()
    selected.connect.assert_not_called()

    key = CiphraKey(slot=1)
    try:
        assert key.device is selected
        assert key.connection_type == ConnectionType.SMARTCARD
    finally:
        key.close()


def test_pcsc_removal_only_closes_selected_reader(pcsc):
    add_reader, monitor = pcsc
    selected = add_reader(SERIAL_A)
    other = add_reader(SERIAL_B)
    key = CiphraKey(serial_number=SERIAL_A)
    observer = monitor.addObserver.call_args.args[0]

    observer.update(monitor, ([], [SimpleNamespace(reader=other.getReader())]))
    assert key.has_device()
    observer.update(monitor, ([], [SimpleNamespace(reader=selected.getReader())]))
    assert not key.has_device()
    selected.release.assert_called_once()


def test_pcsc_timeout_releases_late_connection():
    allow_connect = Event()
    released = Event()
    connection = Mock()
    connection.connect.side_effect = allow_connect.wait
    connection.release.side_effect = released.set

    try:
        with pytest.raises(ConnectTimeout):
            connect_with_timeout(connection, timeout=0)
        connection.release.assert_not_called()
    finally:
        allow_connect.set()
    assert released.wait(1)
    connection.disconnect.assert_called_once()


@pytest.mark.parametrize("requested", [None, SERIAL_B])
def test_usb_selects_by_rescue_serial_or_rejects_ambiguity(monkeypatch, requested):
    module = import_module("ciphrakey.CiphraKey")
    opened = []

    class USBTransport:
        @staticmethod
        def find_devices():
            return (SERIAL_A, SERIAL_B)

        def __init__(self, device):
            self.transmit = Mock(return_value=identity_response(device))
            self.close = Mock()
            opened.append(self)

    monkeypatch.setattr(module, "RescueCiphraKey", USBTransport)
    monkeypatch.setattr(module, "RescueMonitor", Mock())

    if requested is None:
        with pytest.raises(CiphraKeyInvalidStateError, match="Multiple CiphraKeys"):
            CiphraKey(force_rescue=True)
    else:
        key = CiphraKey(force_rescue=True, serial_number=requested)
        try:
            assert key.device is opened[1]
            assert key.connection_type == ConnectionType.RESCUE
            assert key.serial_number == SERIAL_B
        finally:
            key.close()
    for connection in opened:
        connection.transmit.assert_called_once_with(list(RESCUE_SELECT_APDU))
        connection.close.assert_called_once()


def test_usb_monitor_watches_only_the_original_device(monkeypatch):
    module = import_module("ciphrakey.RescueMonitor")
    find = Mock(return_value=None)
    monkeypatch.setattr(module.usb.core, "find", find)
    device = SimpleNamespace(backend=sentinel.backend, idVendor=0x1050, idProduct=0x0407,
                             bus=1, address=17)
    observer = Mock()
    monitor = module.RescueMonitor(SimpleNamespace(device=device), observer, autostart=False)
    monitor._running = True

    monitor._run()

    find.assert_called_once_with(backend=sentinel.backend, idVendor=0x1050, idProduct=0x0407,
                                 bus=1, address=17)
    observer.on_disconnect.assert_called_once_with(device)
