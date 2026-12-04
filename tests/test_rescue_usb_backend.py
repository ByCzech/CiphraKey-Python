import errno
import sys
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import Mock, sentinel

import pytest

from ciphrakey import CiphraKey, CiphraKeyInvalidStateError, CiphraKeyNotFoundError
from ciphrakey.ICCD import ICCD


rescue = import_module("ciphrakey.RescueCiphraKey")


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
def test_direct_usb_uses_platform_libusb(monkeypatch, platform):
    monkeypatch.setattr(rescue, "sys", SimpleNamespace(platform=platform))
    backend = Mock(return_value=sentinel.backend)
    find = Mock(return_value=[])
    monkeypatch.setattr(rescue.usb.backend.libusb1, "get_backend", backend)
    monkeypatch.setattr(rescue.usb.core, "find", find)

    if platform == "win32":
        packaged_libusb = SimpleNamespace(find_library=Mock())
        monkeypatch.setitem(sys.modules, "libusb_package", packaged_libusb)
        expected = {"find_library": packaged_libusb.find_library}
    else:
        monkeypatch.setitem(sys.modules, "libusb_package", None)
        expected = {}

    with pytest.raises(rescue.RescueCiphraKeyNotFoundError):
        rescue.RescueCiphraKey()

    backend.assert_called_once_with(**expected)
    assert find.call_args.kwargs["backend"] is sentinel.backend


def test_direct_usb_reports_missing_libusb_backend(monkeypatch):
    monkeypatch.setattr(rescue, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(rescue.usb.backend.libusb1, "get_backend", Mock(return_value=None))
    find = Mock()
    monkeypatch.setattr(rescue.usb.core, "find", find)

    with pytest.raises(rescue.RescueCiphraKeyInvalidStateError, match="No libusb 1.0 backend"):
        rescue.RescueCiphraKey()

    find.assert_not_called()


def test_direct_usb_recognizes_both_manufacturers(monkeypatch):
    devices = [SimpleNamespace(manufacturer=name) for name in ("ByCzech", "Pol Henarejos", "Other")]
    monkeypatch.setattr(rescue.usb.backend.libusb1, "get_backend", Mock(return_value=sentinel.backend))
    monkeypatch.setattr(rescue.usb.core, "find", Mock(return_value=devices))

    assert list(rescue.RescueCiphraKey.find_devices()) == devices[:2]


def test_iccd_reads_a_new_reply_after_each_time_extension():
    keepalive = bytes.fromhex("80000000000000800000")
    done = bytes.fromhex("800200000000000000009000")
    transport = Mock()
    transport.exchange.return_value = keepalive
    transport.read.side_effect = [keepalive, done]

    assert ICCD(transport).SendApdu(bytes.fromhex("801c0100")) == b"\x90\x00"
    transport.exchange.assert_called_once()
    assert transport.read.call_count == 2


def test_iccd_times_out_without_replaying_the_request(monkeypatch):
    iccd = import_module("ciphrakey.ICCD")
    monkeypatch.setattr(iccd, "monotonic", Mock(side_effect=[0, 301]))
    transport = Mock()
    transport.exchange.return_value = bytes.fromhex("80000000000000800000")

    with pytest.raises(TimeoutError, match="ICCD response"):
        ICCD(transport).SendApdu(bytes.fromhex("801c0100"))

    transport.exchange.assert_called_once()
    transport.read.assert_not_called()


@pytest.fixture
def rescue_device(monkeypatch):
    class RescueInterface(list):
        bInterfaceClass = 0xFF

    configuration = [
        RescueInterface([
            SimpleNamespace(bEndpointAddress=0x81, bmAttributes=2),
            SimpleNamespace(bEndpointAddress=0x02, bmAttributes=2),
        ]),
    ]
    device = Mock(manufacturer="Pol Henarejos")
    device.get_active_configuration.return_value = configuration
    monkeypatch.setattr(rescue, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(rescue.usb.backend.libusb1, "get_backend", Mock(return_value=sentinel.backend))
    monkeypatch.setattr(rescue.usb.core, "find", Mock(return_value=[device]))
    monkeypatch.setattr(rescue.usb.util, "dispose_resources", Mock())
    monkeypatch.setattr(rescue.RescueCiphraKey, "powerOff", Mock())
    return device


def test_direct_usb_reuses_active_configuration(rescue_device):
    key = rescue.RescueCiphraKey()

    assert key.device is rescue_device
    rescue_device.get_active_configuration.assert_called_once()
    rescue_device.set_configuration.assert_not_called()
    key.close()


def test_direct_usb_configures_an_unconfigured_device(rescue_device):
    rescue_device.get_active_configuration.side_effect = [
        rescue.usb.core.USBError("Configuration not set"),
        rescue_device.get_active_configuration.return_value,
    ]

    key = rescue.RescueCiphraKey()

    assert key.device is rescue_device
    rescue_device.set_configuration.assert_called_once_with()
    assert rescue_device.get_active_configuration.call_count == 2
    key.close()


@pytest.mark.parametrize(("code", "error", "message"), [
    (-6, errno.EBUSY, "Resource busy"),
    (-3, errno.EACCES, "Access denied"),
])
def test_rescue_preserves_usb_error(rescue_device, code, error, message):
    usb_error = rescue.usb.core.USBError(message, code, error)
    rescue_device.get_active_configuration.side_effect = usb_error

    with pytest.raises(CiphraKeyInvalidStateError, match=message) as exc_info:
        CiphraKey(force_rescue=True)

    assert exc_info.value.__cause__ is usb_error
    rescue_device.set_configuration.assert_not_called()


def test_rescue_reports_not_found_when_no_device_matches(rescue_device):
    rescue.usb.core.find.return_value = []

    with pytest.raises(CiphraKeyNotFoundError, match="Not found any CiphraKey device"):
        CiphraKey(force_rescue=True)


def test_short_usb_write_is_not_replayed(rescue_device):
    key = rescue.RescueCiphraKey()
    rescue_device.write.return_value = 1
    try:
        with pytest.raises(rescue.RescueCiphraKeyInvalidStateError, match="Short USB write"):
            key.write(b"\x01\x02")
        rescue_device.write.assert_called_once_with(0x02, b"\x01\x02", 2000)
    finally:
        key.close()


def test_reconnect_cannot_find_another_usb_device(rescue_device):
    key = rescue.RescueCiphraKey()
    find = rescue.usb.core.find
    find.reset_mock()

    try:
        assert key.reconnect() is key
        assert key.device is rescue_device
    finally:
        key.close()
    with pytest.raises(rescue.RescueCiphraKeyNotFoundError):
        key.reconnect()
    find.assert_not_called()
