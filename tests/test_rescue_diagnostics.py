from importlib import import_module
from unittest.mock import Mock

import pytest

from ciphrakey import APDUResponse, CiphraKey, CiphraKeyInvalidStateError, Platform


IDENTITY = bytes.fromhex("01020802 0123456789ABCDEF")
CURRENT_IDENTITY = IDENTITY + (1132).to_bytes(4, "big")


@pytest.fixture
def rescue(monkeypatch):
    class TestRescueTransport:
        find_devices = Mock(return_value=[object()])
        transmit = Mock()
        close = Mock()

        def __init__(self, device=None):
            pass

    transport = TestRescueTransport()
    monitor = Mock()
    module = import_module("ciphrakey.CiphraKey")
    monkeypatch.setattr(module, "RescueCiphraKey", TestRescueTransport)
    monkeypatch.setattr(module, "RescueMonitor", Mock(return_value=monitor))
    return transport, monitor


@pytest.mark.parametrize(("response", "build"), [
    (IDENTITY[:4], None),
    (IDENTITY, None),
    (CURRENT_IDENTITY, 1132),
    (bytes([Platform.RP2040]) + IDENTITY[1:] + bytes(4), 0),
    (CURRENT_IDENTITY + b"\x00", 1132),
])
def test_pico_rescue_identity(rescue, response, build):
    transport, _ = rescue
    transport.transmit.return_value = (list(response), 0x90, 0x00)

    key = CiphraKey(force_rescue=True)

    assert key.version == (8, 2)
    assert key.build_number == build
    assert key.serial_number == (0 if len(response) == 4 else 0x0123456789ABCDEF)


@pytest.mark.parametrize("size", [0, 3, 5, 11, 13, 15])
def test_truncated_identity_closes_the_connection(rescue, size):
    transport, monitor = rescue
    transport.transmit.return_value = (list(CURRENT_IDENTITY[:size]), 0x90, 0)

    with pytest.raises(CiphraKeyInvalidStateError, match="Truncated Rescue identity"):
        CiphraKey(force_rescue=True)

    monitor.stop.assert_not_called()
    transport.close.assert_called_once()


def test_secure_info_reads_secure_boot_status(rescue):
    transport, _ = rescue
    transport.transmit.side_effect = [
        (list(CURRENT_IDENTITY), 0x90, 0),
        (list(CURRENT_IDENTITY), 0x90, 0),
        ([0, 0, 0xFF], 0x90, 0),
    ]
    key = CiphraKey(force_rescue=True)

    assert key.secure_info() == {"enabled": False, "locked": False, "boot_key": 0xFF}
    assert transport.transmit.call_args.args[0][:4] == [0x80, 0x1E, 0x03, 0x00]


@pytest.mark.parametrize("response", [[], [0, 0], [1, 0, 0, 0], [2, 0, 0]])
def test_secure_info_rejects_malformed_status(rescue, response):
    transport, _ = rescue
    transport.transmit.side_effect = [
        (list(CURRENT_IDENTITY), 0x90, 0),
        (list(CURRENT_IDENTITY), 0x90, 0),
        (response, 0x90, 0),
    ]
    key = CiphraKey(force_rescue=True)

    with pytest.raises(CiphraKeyInvalidStateError, match="Invalid Rescue Secure Boot status"):
        key.secure_info()


@pytest.mark.parametrize(("responses", "status"), [
    ([([], 0x6A, 0x82)], "6A82"),
    ([(list(CURRENT_IDENTITY), 0x90, 0), ([0, 0, 0xFF], 0x90, 1)], "9001"),
])
def test_secure_info_requires_successful_apdus(rescue, responses, status):
    transport, _ = rescue
    transport.transmit.side_effect = [
        (list(CURRENT_IDENTITY), 0x90, 0),
        *responses,
    ]
    key = CiphraKey(force_rescue=True)

    with pytest.raises(APDUResponse, match=f"SW:{status}"):
        key.secure_info()

    assert transport.transmit.call_count == 1 + len(responses)


def test_get_phy_preserves_the_rescue_response(rescue):
    transport, _ = rescue
    profile = bytes.fromhex("06020000 0C020302 7301FF")
    transport.transmit.side_effect = [
        (list(CURRENT_IDENTITY), 0x90, 0),
        (list(CURRENT_IDENTITY), 0x90, 0),
        (profile, 0x90, 0),
    ]
    key = CiphraKey(force_rescue=True)
    try:
        assert key.get_phy().serialize() == profile
        assert transport.transmit.call_args.args[0][:4] == [0x80, 0x1E, 1, 0]
    finally:
        key.close()


@pytest.mark.parametrize(("responses", "error"), [
    ([(b"", 0x6A, 0x82)], APDUResponse),
    ([(CURRENT_IDENTITY, 0x90, 0), (b"\x05\x01", 0x90, 0)], CiphraKeyInvalidStateError),
])
def test_phy_read_failure_prevents_brightness_write(rescue, responses, error):
    transport, _ = rescue
    transport.transmit.side_effect = [(CURRENT_IDENTITY, 0x90, 0), *responses]
    key = CiphraKey(force_rescue=True)
    try:
        with pytest.raises(error):
            key.set_led_brightness(60)
        assert transport.transmit.call_count == 1 + len(responses)
        assert all(args.args[0][1] != 0x1C for args in transport.transmit.call_args_list)
    finally:
        key.close()
