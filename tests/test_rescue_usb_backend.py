import sys
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import Mock, sentinel

import pytest


rescue = import_module("picokey.RescuePicoKey")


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

    with pytest.raises(rescue.RescuePicoKeyNotFoundError):
        rescue.RescuePicoKey()

    backend.assert_called_once_with(**expected)
    assert find.call_args.kwargs["backend"] is sentinel.backend


def test_direct_usb_reports_missing_libusb_backend(monkeypatch):
    monkeypatch.setattr(rescue, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(rescue.usb.backend.libusb1, "get_backend", Mock(return_value=None))
    find = Mock()
    monkeypatch.setattr(rescue.usb.core, "find", find)

    with pytest.raises(rescue.RescuePicoKeyInvalidStateError, match="No libusb 1.0 backend"):
        rescue.RescuePicoKey()

    find.assert_not_called()
