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

import sys
import usb.core
import usb.util
import usb.backend.libusb1
from .ICCD import ICCD
from .core.log import get_logger

logger = get_logger("RescueCiphraKey")

class RescueCiphraKeyError(Exception):
    pass

class RescueCiphraKeyNotFoundError(RescueCiphraKeyError):
    pass

class RescueCiphraKeyInvalidStateError(RescueCiphraKeyError):
    pass

class RescueCiphraKey:

    @staticmethod
    def find_devices():
        def has_ccid(device):
            if device.bDeviceClass == 0x0B:
                return True
            return any(usb.util.find_descriptor(cfg, bInterfaceClass=0x0B) is not None
                       for cfg in device)

        if sys.platform == "win32":
            import libusb_package

            backend = usb.backend.libusb1.get_backend(find_library=libusb_package.find_library)
        else:
            backend = usb.backend.libusb1.get_backend()
        if backend is None:
            raise RescueCiphraKeyInvalidStateError("No libusb 1.0 backend available")
        devices = usb.core.find(find_all=True, custom_match=has_ccid, backend=backend)
        for device in devices:
            if device.manufacturer in ('ByCzech', 'Pol Henarejos'):
                yield device

    def __init__(self, device=None):
        self.__dev = None
        self.__active = None
        if device is None:
            devices = list(self.find_devices())
            if not devices:
                raise RescueCiphraKeyNotFoundError("Not found any CiphraKey device")
            if len(devices) != 1:
                raise RescueCiphraKeyInvalidStateError("Multiple USB candidates. Select a CiphraKey by serial number.")
            device = devices[0]

        self.__dev = device
        try:
            try:
                cfg = device.get_active_configuration()
            except usb.core.USBError as e:
                # PyUSB reports an unconfigured device without a backend error code.
                if e.backend_error_code is not None or e.strerror != "Configuration not set":
                    raise
                device.set_configuration()
                cfg = device.get_active_configuration()

            for interface in cfg:
                if interface.bInterfaceClass != 0xFF:
                    continue
                endpoints = list(interface)
                ep_in = next((ep for ep in endpoints
                              if usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_IN
                              and usb.util.endpoint_type(ep.bmAttributes) != usb.util.ENDPOINT_TYPE_INTR), None)
                ep_out = next((ep for ep in endpoints
                               if usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_OUT), None)
                if ep_in is not None and ep_out is not None:
                    self.__in = ep_in.bEndpointAddress
                    self.__out = ep_out.bEndpointAddress
                    self.__iccd = ICCD(self)
                    self.powerOff()
                    return
            raise RescueCiphraKeyNotFoundError("No Rescue USB interface found on the device")
        except Exception:
            self.close()
            raise

    @property
    def device(self):
        return self.__dev

    @property
    def serial_number(self) -> str:
        return usb.util.get_string(self.__dev, self.__dev.iSerialNumber)

    def close(self):
        logger.debug("Closing device")
        device = self.__dev
        self.__dev = None
        if device is not None:
            try:
                usb.util.dispose_resources(device)
            except usb.core.USBError as e:
                logger.debug("Error during USB cleanup: %s", e)

    def has_card(self):
        return self.__dev is not None

    def __exit__(self, exc_type, exc, tb):
        self.close()

    def __del__(self):
        self.close()

    def __str__(self):
        return str(self.__dev)

    def read(self, timeout=2000):
        logger.debug("Reading data from device")
        try:
            ret = self.__dev.read(self.__in, 4096, timeout)
            logger.trace(f"Data read from device: {' '.join([f'{x:02X}' for x in ret])}")
            logger.debug("Read data from device")
            return ret
        except Exception as e:
            logger.error("USB read error: " + str(e))
            raise RescueCiphraKeyInvalidStateError("USB read error: " + str(e))

    def write(self, data, timeout=2000):
        logger.debug("Writing data to device")
        logger.trace(f"Data to write to device: {' '.join([f'{x:02X}' for x in data])}")
        try:
            written = self.__dev.write(self.__out, data, timeout)
        except Exception as e:
            logger.error("USB write error: " + str(e))
            raise RescueCiphraKeyInvalidStateError("USB write error: " + str(e)) from e
        if written != len(data):
            raise RescueCiphraKeyInvalidStateError(f"Short USB write: {written} of {len(data)} bytes")
        logger.debug("Wrote data to device")

    def exchange(self, data, timeout=2000):
        logger.debug("Exchanging data with device")
        try:
            self.write(data=data, timeout=timeout)
        except Exception as e:
            logger.error("USB write error: " + str(e))
            raise RescueCiphraKeyInvalidStateError("USB write error: " + str(e))
        try:
            ret = self.read(timeout=timeout)
        except Exception as e:
            logger.error("USB read error: " + str(e))
            raise RescueCiphraKeyInvalidStateError("USB read error: " + str(e))
        return ret

    def powerOn(self):
        logger.debug("Powering on device")
        if (not self.__active):
            self.__active = True
            logger.debug("Device powered on")
            return self.__iccd.IccPowerOn()

    def powerOff(self):
        logger.debug("Powering off device")
        if (self.__active or self.__active is None):
            logger.debug("Device powered off")
            self.__iccd.IccPowerOff()
            logger.debug("ICCD powered off")
            self.__active = False

    def transmit(self, apdu):
        if (not self.__active):
            self.powerOn()
        rapdu = self.__iccd.SendApdu(apdu=apdu)
        return rapdu[:-2], rapdu[-2], rapdu[-1]

    def reconnect(self):
        """Reset ICCD on the current USB handle without discovering a new device."""
        if self.__dev is None:
            raise RescueCiphraKeyNotFoundError("No device connected")
        self.powerOff()
        return self
