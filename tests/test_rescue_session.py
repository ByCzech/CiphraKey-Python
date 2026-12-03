import sys
from importlib import import_module
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, call, sentinel

import pytest

from ciphrakey import (
    APDUResponse, CiphraKey, CiphraKeyInvalidStateError, CiphraKeyNotFoundError,
    CiphraKeyOutcomeUnknownError,
)
from ciphrakey.CiphraKey import ConnectionType, ConnectTimeout, RESCUE_SELECT_APDU, connect_with_timeout


SERIAL_A = 0x0123456789ABCDEF
SERIAL_B = 0xFEDCBA9876543210


class CardConnectionException(Exception):
    pass


def identity_response(serial):
    return (list(bytes.fromhex("01020802") + serial.to_bytes(8, "big")), 0x90, 0)


@pytest.fixture
def pcsc(monkeypatch):
    readers = []
    monkeypatch.setitem(sys.modules, "smartcard.Exceptions",
                        SimpleNamespace(NoCardException=type("NoCardException", (Exception,), {}),
                                        CardConnectionException=CardConnectionException))
    monkeypatch.setitem(sys.modules, "smartcard.scard", SimpleNamespace(SCARD_LEAVE_CARD=0))
    monkeypatch.setitem(sys.modules, "smartcard.System", SimpleNamespace(readers=lambda: readers))

    def add_reader(serial=None):
        card = Mock()
        card.transmit.return_value = identity_response(serial) if serial else ([], 0x6A, 0x82)
        readers.append(Mock(createConnection=Mock(return_value=card)))
        return card

    return add_reader


def test_serial_selects_rescue_card_and_releases_other_readers(pcsc):
    add_reader = pcsc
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
    selected.release.assert_called_once()


@pytest.mark.parametrize("requested", [None, SERIAL_A])
def test_pcsc_rejects_multiple_matching_keys(pcsc, requested):
    add_reader = pcsc
    first = add_reader(SERIAL_A)
    second = add_reader(SERIAL_B if requested is None else SERIAL_A)

    with pytest.raises(CiphraKeyInvalidStateError, match="Multiple CiphraKeys"):
        CiphraKey(serial_number=requested)

    first.release.assert_called_once()
    second.release.assert_called_once()
    first.getATR.assert_not_called()
    second.getATR.assert_not_called()


def test_explicit_slot_has_no_fallback(pcsc):
    add_reader = pcsc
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


def test_pcsc_removal_closes_the_selected_session_without_card_events(pcsc):
    add_reader = pcsc
    selected = add_reader(SERIAL_A)
    other = add_reader(SERIAL_B)
    released = Event()
    selected.getATR.side_effect = CardConnectionException("Reader no longer available")
    selected.release.side_effect = released.set

    key = CiphraKey(serial_number=SERIAL_A)
    try:
        assert released.wait(3)
        assert not key.has_device()
        with pytest.raises(CiphraKeyNotFoundError):
            key.secure_info()
    finally:
        key.close()

    selected.getATR.assert_called_once()
    selected.release.assert_called_once()
    selected.transmit.assert_called_once_with(list(RESCUE_SELECT_APDU))
    selected.reconnect.assert_not_called()
    other.getATR.assert_not_called()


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


@pytest.mark.parametrize("backup", [False, True])
def test_write_with_lost_response_closes_session_without_replay(pcsc, backup):
    add_reader = pcsc
    selected = add_reader(SERIAL_A)
    if backup:
        other = add_reader(SERIAL_B)
    key = CiphraKey(serial_number=SERIAL_A)
    lost_response = TimeoutError("Lost write response")
    selected.transmit.side_effect = lost_response
    selected.transmit.reset_mock()

    with pytest.raises(CiphraKeyOutcomeUnknownError, match="0123456789ABCDEF") as error:
        key.phy([1, 2, 3])

    assert error.value.__cause__ is lost_response
    assert not key.has_device()
    selected.transmit.assert_called_once()
    assert selected.transmit.call_args.args[0][:4] == [0x80, 0x1C, 0x01, 0x00]
    selected.reconnect.assert_not_called()
    selected.release.assert_called_once()
    with pytest.raises(CiphraKeyNotFoundError):
        key.resend()
    with pytest.raises(CiphraKeyNotFoundError):
        key.phy([1, 2, 3])
    selected.transmit.assert_called_once()
    if backup:
        other.transmit.assert_called_once_with(list(RESCUE_SELECT_APDU))


def test_failed_get_response_has_unknown_original_command_outcome(pcsc):
    add_reader = pcsc
    card = add_reader(SERIAL_A)
    key = CiphraKey()
    card.transmit.reset_mock()
    card.transmit.side_effect = [([], 0x61, 8), TimeoutError("Lost continuation")]

    with pytest.raises(CiphraKeyOutcomeUnknownError):
        key.send(0x1C, cla=0x80, p1=1)

    assert card.transmit.call_args_list == [
        call([0x80, 0x1C, 1, 0, 0, 0, 0]),
        call([0, 0xC0, 0, 0, 8]),
    ]
    assert not key.has_device()
    card.reconnect.assert_not_called()


def test_explicit_rejection_does_not_close_session(pcsc):
    add_reader = pcsc
    card = add_reader(SERIAL_A)
    key = CiphraKey()
    card.transmit.side_effect = [([], 0x69, 0x85), ([0xAA], 0x90, 0)]

    try:
        with pytest.raises(APDUResponse, match="SW:6985"):
            key.send(0x1C, cla=0x80, p1=1)
        assert key.has_device()
        assert key.resend() == (b"\xAA", 0x90, 0)
    finally:
        key.close()


def test_failed_select_is_reported_before_write(pcsc):
    add_reader = pcsc
    card = add_reader(SERIAL_A)
    key = CiphraKey()
    card.transmit.reset_mock()
    card.transmit.side_effect = OSError("Card removed")

    with pytest.raises(CiphraKeyInvalidStateError, match="Rescue transmission failed") as error:
        key.reboot()

    assert not isinstance(error.value, CiphraKeyOutcomeUnknownError)
    card.transmit.assert_called_once_with(list(RESCUE_SELECT_APDU))
    assert not key.has_device()
