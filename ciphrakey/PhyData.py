
"""
This file is part of CiphraKey-Python.
https://github.com/ByCzech/CiphraKey-Python

Copyright (c) 2025-2026 Jaroslav Mikulík.
Based on pypicokey by Pol Henarejos.
Copyright (c) 2025 Pol Henarejos.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, version 3.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.
"""

from copy import copy
from typing import Optional, Tuple

from .core import NamedIntEnum


# Predefined VID/PID for known vendors
class KnownVendor:
    """Predefined VID:PID combinations for known vendors."""
    NITROKEY_HSM = (0x20a0, 0x4230)
    NITROKEY_FIDO2 = (0x20a0, 0x42b1)
    NITROKEY_PRO = (0x20a0, 0x4108)
    NITROKEY_3 = (0x20a0, 0x42b2)
    NITROKEY_START = (0x20a0, 0x4211)
    YUBIKEY_4_5 = (0x1050, 0x0407)
    YUBIKEY_NEO = (0x1050, 0x0116)
    YUBICO_YUBIHSM = (0x1050, 0x0030)
    FSIJ_GNUK = (0x234b, 0x0000)
    GNUPG_EV = (0x1209, 0x2440)
    PICO_DEFAULT = (0xFEFF, 0xFCFD)

    @classmethod
    def get_all(cls) -> dict:
        """Return all predefined vendors as a dict."""
        return {
            "Nitrokey HSM": cls.NITROKEY_HSM,
            "Nitrokey FIDO2": cls.NITROKEY_FIDO2,
            "Nitrokey Pro": cls.NITROKEY_PRO,
            "Nitrokey 3": cls.NITROKEY_3,
            "Nitrokey Start": cls.NITROKEY_START,
            "Yubikey 4/5": cls.YUBIKEY_4_5,
            "Yubikey NEO": cls.YUBIKEY_NEO,
            "Yubico YubiHSM": cls.YUBICO_YUBIHSM,
            "FSIJ Gnuk": cls.FSIJ_GNUK,
            "GnuPG e.V.": cls.GNUPG_EV,
            "Pico Default": cls.PICO_DEFAULT,
        }


class PhyTag(NamedIntEnum):
    VIDPID = 0x0
    LED_GPIO = 0x4
    LED_BTNESS = 0x5
    OPTS = 0x6
    UP_BTN = 0x8
    USB_PRODUCT = 0x9
    ENABLED_CURVES = 0xA
    ENABLED_USB_ITF = 0xB
    LED_DRIVER = 0xC

class PhyOpt(NamedIntEnum):
    WCID = 0x1
    DIMM = 0x2
    DISABLE_POWER_RESET = 0x4
    LED_STEADY = 0x8

class PhyCurve(NamedIntEnum):
    SECP256R1 = 0x1
    SECP384R1 = 0x2
    SECP521R1 = 0x4
    SECP256K1 = 0x8
    BP256R1 = 0x10
    BP384R1 = 0x20
    BP512R1 = 0x40
    ED25519 = 0x80
    ED448 = 0x100
    CURVE25519 = 0x200
    CURVE448 = 0x400

class PhyUsbItf(NamedIntEnum):
    CCID = 0x1
    WCID = 0x2
    HID = 0x4
    KB = 0x8
    LWIP = 0x10

class PhyLedDriver(NamedIntEnum):
    PICO = 0x1
    PIMORONI = 0x2
    WS2812 = 0x3
    CYW43 = 0x4
    NEOPIXEL = 0x5
    NONE = 0xFF


class PhyLedOrder(NamedIntEnum):
    RGB = 0
    RBG = 1
    GRB = 2
    GBR = 3
    BRG = 4
    BGR = 5


_PHY_FIELDS = {
    PhyTag.VIDPID: ("vidpid", 4),
    PhyTag.LED_GPIO: ("led_gpio", 1),
    PhyTag.LED_BTNESS: ("led_brightness", 1),
    PhyTag.OPTS: ("opts", 2),
    PhyTag.UP_BTN: ("up_btn", 1),
    PhyTag.USB_PRODUCT: ("usb_product", None),
    PhyTag.ENABLED_CURVES: ("enabled_curves", 4),
    PhyTag.ENABLED_USB_ITF: ("enabled_usb_itf", 1),
    PhyTag.LED_DRIVER: ("led_driver", None),
}


def _uint_bytes(name, value, size):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 256**size:
        raise ValueError(f"{name} must be an unsigned {size * 8}-bit integer")
    return value.to_bytes(size, "big")


class PhyData:
    def __init__(self, **kwargs):
        self.vidpid = kwargs.get("vidpid")
        self.led_gpio = kwargs.get("led_gpio")
        self.led_brightness = kwargs.get("led_brightness")
        self.opts = kwargs.get("opts", 0)
        self.up_btn = kwargs.get("up_btn")
        self.usb_product = kwargs.get("usb_product")
        self.enabled_curves = kwargs.get("enabled_curves")
        self.enabled_usb_itf = kwargs.get("enabled_usb_itf")
        self.led_driver = kwargs.get("led_driver")
        self.led_order = kwargs.get("led_order")
        self._records = None

    @property
    def vid(self):
        if not self.vidpid:
            return None
        return (self.vidpid[0] << 8) | self.vidpid[1]

    @vid.setter
    def vid(self, value):
        raw = _uint_bytes("VID", value, 2)
        self.vidpid = bytearray(self.vidpid or bytes(4))
        self.vidpid[:2] = raw

    @property
    def pid(self):
        if not self.vidpid:
            return None
        return (self.vidpid[2] << 8) | self.vidpid[3]

    @pid.setter
    def pid(self, value):
        raw = _uint_bytes("PID", value, 2)
        self.vidpid = bytearray(self.vidpid or bytes(4))
        self.vidpid[2:] = raw

    @staticmethod
    def _decode_field(tag, raw):
        name, size = _PHY_FIELDS[tag]
        if size is not None and len(raw) != size:
            raise ValueError(f"Invalid PHY field length for {name}: {len(raw)}")
        if tag == PhyTag.VIDPID:
            return {"vidpid": raw}
        if tag == PhyTag.USB_PRODUCT:
            # Preserve the on-wire bytes for existing names, including legacy names
            # without a terminator. A new name is validated when serialized.
            if not 1 <= len(raw) <= 32 or (len(raw) == 32 and raw[-1] != 0):
                raise ValueError("Invalid PHY USB product name length")
            return {"usb_product": raw.split(b"\x00", 1)[0].decode("ascii", "surrogateescape")}
        if tag == PhyTag.LED_DRIVER:
            if len(raw) not in (1, 2):
                raise ValueError(f"Invalid PHY LED driver length: {len(raw)}")
            return {"led_driver": raw[0], "led_order": raw[1] if len(raw) == 2 else None}
        return {name: int.from_bytes(raw, "big")}

    def _encode_field(self, tag):
        name, size = _PHY_FIELDS[tag]
        value = getattr(self, name)
        if tag == PhyTag.LED_DRIVER and self.led_order is not None:
            if value is None:
                raise ValueError("PHY LED color order requires a driver")
            order = _uint_bytes("LED color order", self.led_order, 1)
            if self.led_order > PhyLedOrder.BGR:
                raise ValueError("Invalid PHY LED color order")
            return _uint_bytes(name, value, 1) + order
        if value is None:
            return None
        if tag == PhyTag.VIDPID:
            if not isinstance(value, (bytes, bytearray, list, tuple, memoryview)) or len(value) != 4:
                raise ValueError("PHY VID/PID must contain four bytes")
            return bytes(value)
        if tag == PhyTag.USB_PRODUCT:
            if not isinstance(value, str) or not value.isascii() or "\x00" in value or len(value) > 31:
                raise ValueError("PHY USB product name must contain at most 31 ASCII characters")
            return value.encode("ascii") + b"\x00"
        return _uint_bytes(name, value, size or 1)

    def serialize(self) -> bytes:
        output = bytearray()
        present = set()
        for tag, value in self._records or ():
            present.add(tag)
            if tag in _PHY_FIELDS:
                original = self._decode_field(tag, value)
                current = {name: getattr(self, name) for name in original}
                if current != original or any(
                    isinstance(original[name], int)
                    and (not isinstance(field, int) or isinstance(field, bool))
                    for name, field in current.items()
                ):
                    value = self._encode_field(tag)
            if value is not None:
                output += bytes([tag, len(value)]) + value
        for tag in _PHY_FIELDS:
            if tag in present:
                continue
            value = self._encode_field(tag)
            if tag == PhyTag.OPTS and self._records is not None and value == b"\x00\x00":
                continue
            if value is not None:
                output += bytes([tag, len(value)]) + value
        return bytes(output)

    @classmethod
    def parse(cls, data: bytes) -> "PhyData":
        if not data:
            raise ValueError("Empty PHY profile")
        data = bytes(data)
        records = []
        fields = {}
        position = 0
        while position < len(data):
            if len(data) - position < 2:
                raise ValueError("Truncated PHY field header")
            tag, length = data[position:position + 2]
            position += 2
            value = data[position:position + length]
            if len(value) != length:
                raise ValueError(f"Truncated PHY field 0x{tag:02X}")
            records.append((tag, value))
            if tag in _PHY_FIELDS:
                if _PHY_FIELDS[tag][0] in fields:
                    raise ValueError(f"Duplicate PHY field 0x{tag:02X}")
                fields.update(cls._decode_field(tag, value))
            position += length
        phy = cls(**fields)
        phy._records = tuple(records)
        return phy

    def __repr__(self):
        vals = [f"{k}={v!r}" for k, v in vars(self).items() if not k.startswith("_") and v not in (None, "")]
        return f"PhyData({', '.join(vals)})"

    def __eq__(self, other):
        if not isinstance(other, PhyData):
            return NotImplemented
        return {k: v for k, v in vars(self).items() if not k.startswith("_")} == {
            k: v for k, v in vars(other).items() if not k.startswith("_")
        }

    def copy(self) -> "PhyData":
        """Create a copy of this PhyData."""
        result = copy(self)
        if self.vidpid is not None:
            result.vidpid = bytearray(self.vidpid)
        return result

    def set_vidpid(self, vid: int, pid: int) -> "PhyData":
        """Set VID and PID. Returns self for chaining."""
        self.vidpid = bytearray(_uint_bytes("VID", vid, 2) + _uint_bytes("PID", pid, 2))
        return self

    def set_vidpid_from_vendor(self, vendor: Tuple[int, int]) -> "PhyData":
        """Set VID/PID from a KnownVendor tuple. Returns self for chaining."""
        return self.set_vidpid(vendor[0], vendor[1])

    def set_led(self, gpio: Optional[int] = None, brightness: Optional[int] = None, 
                driver: Optional[int] = None) -> "PhyData":
        """Set LED configuration. Returns self for chaining."""
        if gpio is not None:
            self.led_gpio = gpio
        if brightness is not None:
            self.led_brightness = brightness
        if driver is not None:
            self.led_driver = driver
        return self

    def set_option(self, opt: int, enabled: bool = True) -> "PhyData":
        """Set or clear a physical option flag. Returns self for chaining."""
        if enabled:
            self.opts |= opt
        else:
            self.opts &= ~opt
        return self

    def set_curve(self, curve: int, enabled: bool = True) -> "PhyData":
        """Enable or disable a cryptographic curve. Returns self for chaining."""
        if self.enabled_curves is None:
            self.enabled_curves = 0
        if enabled:
            self.enabled_curves |= curve
        else:
            self.enabled_curves &= ~curve
        return self

    @property
    def is_led_dimmable(self) -> bool:
        return bool(self.opts & PhyOpt.DIMM)

    @is_led_dimmable.setter
    def is_led_dimmable(self, value: bool):
        self.set_option(PhyOpt.DIMM, value)

    @property
    def is_power_reset_disabled(self) -> bool:
        return bool(self.opts & PhyOpt.DISABLE_POWER_RESET)

    @is_power_reset_disabled.setter
    def is_power_reset_disabled(self, value: bool):
        self.set_option(PhyOpt.DISABLE_POWER_RESET, value)

    @property
    def is_led_steady(self) -> bool:
        return bool(self.opts & PhyOpt.LED_STEADY)

    @is_led_steady.setter
    def is_led_steady(self, value: bool):
        self.set_option(PhyOpt.LED_STEADY, value)
