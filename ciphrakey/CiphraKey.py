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

from concurrent.futures import Future, TimeoutError as FutureTimeout
from contextlib import contextmanager
from typing import NamedTuple, Optional, Tuple, Union
import threading
from .APDU import APDUResponse
from .SecureChannel import SecureChannel
from .RescueCiphraKey import RescueCiphraKey, RescueCiphraKeyError, RescueCiphraKeyNotFoundError
from .RescueMonitor import RescueMonitor, RescueMonitorObserver
from .PhyData import PhyData, PhyOpt, PhyCurve, PhyLedDriver, KnownVendor
from .core import NamedIntEnum
from .core.exceptions import (
    CiphraKeyAmbiguousDeviceError,
    CiphraKeyInvalidStateError, CiphraKeyNotFoundError, CiphraKeyOutcomeUnknownError,
)
import usb.core
from .core.log import get_logger

logger = get_logger("CiphraKey")

class Platform(NamedIntEnum):
    RP2040 = 0
    RP2350 = 1
    ESP32  = 2
    EMULATION = 3

class Product(NamedIntEnum):
    UNKNOWN = 0
    HSM     = 1
    FIDO    = 2
    OPENPGP = 3

class ConnectionType(NamedIntEnum):
    UNKNOWN = 0
    SMARTCARD = 1
    RESCUE = 2

class ConnectTimeout(Exception):
    pass

def connect_with_timeout(connection, timeout=2.0, **connect_args):
    result = Future()

    def worker():
        try:
            connection.connect(**connect_args)
        except Exception as e:
            result.set_exception(e)
        else:
            result.set_result(True)

    threading.Thread(target=worker, daemon=True).start()
    try:
        return result.result(timeout)
    except FutureTimeout as e:
        if result.done():
            return result.result()
        result.add_done_callback(lambda _: CiphraKey._close_card(connection))
        raise ConnectTimeout("connection.connect() timed out") from e

RESCUE_SELECT_APDU = (0x00, 0xA4, 0x04, 0x04, 0x08, 0xA0, 0x58, 0x3F,
                      0xC1, 0x9B, 0x7E, 0x4F, 0x21, 0x00)


class _RescueIdentity(NamedTuple):
    platform: Platform
    product: Product
    version: Tuple[int, int]
    serial_number: int
    build_number: Optional[int]


class CiphraKey:

    def __init__(self, slot=-1, force_rescue=False, *, serial_number=None):
        """Open a Rescue session, optionally selecting a key by serial number.

        The serial number can be an integer or a hexadecimal string. By default,
        try PC/SC first and use direct USB if no matching PC/SC key is found.
        An explicit slot restricts discovery to that PC/SC reader.
        """
        if isinstance(serial_number, str):
            serial_number = int(serial_number, 16)
        if serial_number is not None and (type(serial_number) is not int or
                                          not 0 < serial_number < 2**64):
            raise ValueError("Invalid CiphraKey serial number")
        if force_rescue and slot >= 0:
            raise ValueError("A PC/SC slot cannot be used with force_rescue")

        self.__session_lock = threading.Lock()
        self.__apdu = None
        self.__connection_type = ConnectionType.UNKNOWN
        self.__stop_monitor = None
        self.__sc = None
        self.__card = None

        selected = None
        connection_type = ConnectionType.SMARTCARD
        if not force_rescue:
            selected = self._select_card(self._pcsc_candidates(slot), serial_number)
        if selected is None and slot < 0:
            connection_type = ConnectionType.RESCUE
            try:
                selected = self._select_card(self._usb_candidates(), serial_number)
            except (RescueCiphraKeyError, usb.core.USBError) as e:
                raise CiphraKeyInvalidStateError(f"Cannot open CiphraKey over USB: {e}") from e
        if selected is None:
            if serial_number is not None:
                raise CiphraKeyNotFoundError(f"CiphraKey {serial_number:016X} not found")
            raise CiphraKeyNotFoundError("Not found any CiphraKey device")

        self.__card, identity = selected
        self.__connection_type = connection_type
        self.platform, self.product, self.version, self.serial_number, self.build_number = identity
        try:
            self._monitor_card()
        except Exception:
            self.close()
            raise

    @staticmethod
    def _pcsc_candidates(slot):
        from smartcard.Exceptions import NoCardException
        from smartcard.scard import SCARD_LEAVE_CARD
        from smartcard.System import readers

        try:
            available_readers = readers()
        except Exception as e:
            logger.error("Error accessing smartcard readers: %s", e)
            available_readers = []
        if slot >= 0:
            if slot >= len(available_readers):
                raise CiphraKeyNotFoundError(f"PC/SC reader slot {slot} not found")
            available_readers = [available_readers[slot]]
        for reader in available_readers:
            card = reader.createConnection()
            try:
                connect_with_timeout(card, timeout=1.0, disposition=SCARD_LEAVE_CARD)
            except NoCardException:
                CiphraKey._close_card(card)
                continue
            except ConnectTimeout as e:
                # The worker releases the connection when it eventually returns.
                raise CiphraKeyInvalidStateError(f"PC/SC reader {reader}: {e}") from e
            except Exception as e:
                CiphraKey._close_card(card)
                raise CiphraKeyInvalidStateError(f"Cannot open PC/SC reader {reader}: {e}") from e
            yield card

    @staticmethod
    def _usb_candidates():
        for device in RescueCiphraKey.find_devices():
            try:
                yield RescueCiphraKey(device=device)
            except RescueCiphraKeyNotFoundError:
                continue

    @staticmethod
    def _read_rescue_identity(card):
        data, sw1, sw2 = card.transmit(list(RESCUE_SELECT_APDU))
        if (sw1, sw2) != (0x90, 0x00):
            return None
        if len(data) < 4:
            raise CiphraKeyInvalidStateError("Truncated Rescue identity")
        platform = Platform(data[0])
        build = None
        if platform in (Platform.RP2040, Platform.RP2350):
            if len(data) not in (4, 12) and len(data) < 16:
                raise CiphraKeyInvalidStateError("Truncated Rescue identity")
            if len(data) >= 16:
                build = int.from_bytes(data[12:16], 'big')
        serial = int.from_bytes(data[4:12], 'big') if len(data) >= 12 else 0
        return _RescueIdentity(platform, Product(data[1]), (data[2], data[3]), serial, build)

    @classmethod
    def _select_card(cls, candidates, serial_number):
        matches = []
        try:
            for card in candidates:
                try:
                    identity = cls._read_rescue_identity(card)
                except Exception:
                    cls._close_card(card)
                    raise
                if identity is None or (serial_number is not None and identity.serial_number != serial_number):
                    cls._close_card(card)
                    continue
                matches.append((card, identity))
                if len(matches) > 1:
                    message = "Multiple CiphraKeys found. Specify a serial number."
                    if serial_number is not None:
                        message = f"Multiple CiphraKeys have serial number {serial_number:016X}"
                    raise CiphraKeyAmbiguousDeviceError(message)
            return matches.pop() if matches else None
        finally:
            for card, _ in matches:
                cls._close_card(card)

    def _monitor_card(self):
        if self.__connection_type == ConnectionType.RESCUE:
            key = self

            class USBObserver(RescueMonitorObserver):
                def on_disconnect(self, device):
                    key.close()

            monitor = RescueMonitor(device=self.__card, cls_callback=USBObserver(), autostart=False)
            self.__stop_monitor = monitor.stop
            monitor.start()
        else:
            stopped = threading.Event()
            self.__stop_monitor = stopped.set
            threading.Thread(target=self._monitor_pcsc, args=(stopped,), daemon=True).start()

    def _monitor_pcsc(self, stopped):
        from smartcard.Exceptions import CardConnectionException

        while not stopped.wait(0.5):
            with self.__session_lock:
                if self.__card is None:
                    return
                try:
                    # getATR checks the open PC/SC handle via SCardStatus.
                    self.__card.getATR()
                except CardConnectionException as e:
                    logger.debug("PC/SC session lost: %s", e)
                    detached = self._detach_card()
                else:
                    continue
            self._release_card(*detached)
            return

    @property
    def device(self):
        return self.__card

    def has_device(self):
        return self.__card is not None

    @property
    def connection_type(self):
        return self.__connection_type

    @staticmethod
    def _close_card(card):
        if isinstance(card, RescueCiphraKey):
            card.close()
        else:
            for cleanup in (card.disconnect, card.release):
                try:
                    cleanup()
                except Exception as e:
                    logger.debug("Error during PC/SC cleanup: %s", e)

    def _detach_card(self):
        """Clear session state with the session lock held."""
        card = self.__card
        if card is None:
            return None
        stop_monitor = self.__stop_monitor
        self.__card = None
        self.__sc = None
        self.__apdu = None
        self.__stop_monitor = None
        return card, stop_monitor

    def _release_card(self, card, stop_monitor):
        try:
            if stop_monitor is not None:
                stop_monitor()
        except Exception as e:
            logger.debug("Error stopping the device monitor: %s", e)
        finally:
            self._close_card(card)

    def close(self):
        with self.__session_lock:
            detached = self._detach_card()
        if detached is not None:
            self._release_card(*detached)

    @contextmanager
    def _exchange(self, *, read_only=False):
        """Keep the original transport alive for the entire APDU exchange."""
        detached = None
        try:
            with self.__session_lock:
                if self.__card is None:
                    raise CiphraKeyNotFoundError("No device connected")
                try:
                    yield self.__card
                except (APDUResponse, CiphraKeyInvalidStateError):
                    raise
                except Exception as e:
                    detached = self._detach_card()
                    if read_only:
                        raise CiphraKeyInvalidStateError(f"Rescue transmission failed: {e}") from e
                    target = (f"CiphraKey {self.serial_number:016X}"
                              if self.serial_number else "the same CiphraKey")
                    raise CiphraKeyOutcomeUnknownError(
                        f"Command outcome unknown on {target}. Open a new session and verify "
                        f"the device state before repeating the command. {e}"
                    ) from e
        finally:
            if detached is not None:
                self._release_card(*detached)

    def transmit(self, apdu: list[int]):
        with self._exchange() as card:
            return card.transmit(apdu)

    def send(self, command: int, cla: int = 0x00, p1: int =0x00, p2: int=0x00, ne : Optional[int] = None, data : Optional[list[int]] = None, codes : list[int] = []):
        logger.debug(f"Sending command {hex(command)} with cla={hex(cla)}, p1={hex(p1)}, p2={hex(p2)}, ne={ne}")
        lc = []
        dataf = []
        if (data):
            lc = [0x00] + list(len(data).to_bytes(2, 'big'))
            dataf = list(data)
        else:
            lc = [0x00*3]
        if (ne is None):
            le = [0x00, 0x00]
        else:
            le = list(ne.to_bytes(2, 'big'))
        if (isinstance(command, list) and len(command) > 1):
            apdu = command
        else:
            apdu = [cla, command]

        apdu = apdu + [p1, p2] + lc + dataf + le
        with self._exchange() as card:
            self.__apdu = apdu
            return self._send_apdu(card, apdu, codes)

    def _send_apdu(self, card, apdu, codes):
        logger.trace(f"APDU -> {' '.join([f'{x:02X}' for x in apdu])}")
        if (self.__sc):
            apdu = self.__sc.wrap_apdu(apdu)
            logger.trace(f"Wrapped APDU -> {' '.join([f'{x:02X}' for x in apdu])}")

        response, sw1, sw2 = card.transmit(apdu)

        code = (sw1<<8|sw2)
        if (sw1 != 0x90):
            if (sw1 == 0x63 and sw2 & 0xF0 == 0xC0):
                pass
            elif (sw1 == 0x61):
                response = []
                while (sw1 == 0x61):
                    apdu = [0x00, 0xC0, 0x00, 0x00, sw2]
                    resp, sw1, sw2 = card.transmit(apdu)
                    response += resp
                code = (sw1<<8|sw2)
            if (code not in codes and code != 0x9000):
                raise APDUResponse(sw1, sw2)
        logger.trace(f"Response APDU <- {' '.join([f'{x:02X}' for x in response])}, SW1={sw1:02X}, SW2={sw2:02X}")
        if (self.__sc):
            response, code = self.__sc.unwrap_rapdu(response)
            logger.trace(f"Unwrapped RAPDU <- {' '.join([f'{x:02X}' for x in response])}, Code={code:04X}")
            if (code not in codes and code != 0x9000):
                raise APDUResponse(code >> 8, code & 0xff)
        return bytes(response), code

    def resend(self):
        with self._exchange() as card:
            apdu = self.__apdu
            if apdu is None:
                raise CiphraKeyInvalidStateError("No command to resend")
            if self.__sc:
                apdu = self.__sc.wrap_apdu(apdu)
            response, sw1, sw2 = card.transmit(apdu)
            return bytes(response), sw1, sw2

    def open_secure_channel(self, shared: bytes, nonce: bytes, token: bytes, pbkeyBytes: bytes):
        logger.debug("Opening secure channel")
        sc = SecureChannel(shared=shared, nonce=nonce)
        res = sc.verify_token(token, pbkeyBytes)
        if (not res):
            raise Exception('Secure Channel token verification failed')
        with self.__session_lock:
            if self.__card is None:
                raise CiphraKeyNotFoundError("No device connected")
            self.__sc = sc

    def select_applet(self):
        logger.debug("Selecting rescue applet")
        with self._exchange(read_only=True) as card:
            return card.transmit(list(RESCUE_SELECT_APDU))

    def phy(self, data : Optional[list[int]] = None):
        if data is not None:
            self.send(0x1C, cla=0x80, p1=0x01, data=data)
            return

        _, sw1, sw2 = self.select_applet()
        if (sw1, sw2) != (0x90, 0x00):
            raise APDUResponse(sw1, sw2)
        response, status = self.send(0x1E, cla=0x80, p1=0x01, ne=256)
        if status != 0x9000:
            raise APDUResponse(status >> 8, status & 0xFF)
        try:
            return PhyData.parse(response)
        except ValueError as e:
            raise CiphraKeyInvalidStateError(f"Invalid Rescue PHY profile: {e}") from e

    def flash_info(self):
        logger.debug("Retrieving flash info")
        try:
            self.select_applet()
            resp, sw = self.send(0x1E, cla=0x80, p1=0x02)
            free = int.from_bytes(resp[0:4], 'big')
            used = int.from_bytes(resp[4:8], 'big')
            total = int.from_bytes(resp[8:12], 'big')
            nfiles = int.from_bytes(resp[12:16], 'big')
            size = int.from_bytes(resp[16:20], 'big')
        except Exception:
            free = used = total = nfiles = size = 0
        return {
            'free': free,
            'used': used,
            'total': total,
            'nfiles': nfiles,
            'size': size
        }

    def secure_info(self):
        logger.debug("Retrieving secure boot info")
        _, sw1, sw2 = self.select_applet()
        if (sw1, sw2) != (0x90, 0x00):
            raise APDUResponse(sw1, sw2)
        resp, sw = self.send(0x1E, cla=0x80, p1=0x03)
        if sw != 0x9000:
            raise APDUResponse(sw >> 8, sw & 0xFF)
        if len(resp) != 3 or resp[0] not in (0, 1) or resp[1] not in (0, 1):
            raise CiphraKeyInvalidStateError("Invalid Rescue Secure Boot status response")
        return {
            'enabled': resp[0] != 0,
            'locked': resp[1] != 0,
            'boot_key': resp[2]
        }

    def secure_boot(self, bootkey_index: int = 0, lock: bool = False):
        logger.debug(f"Setting secure boot: bootkey_index={bootkey_index}, lock={lock}")
        self.select_applet()
        data = bytes([bootkey_index & 0xFF, 1 if lock else 0])
        self.send(0x1C, cla=0x80, p1=0x02, data=data)

    def reboot(self, bootsel: bool = False):
        logger.debug("Rebooting device into BOOTSEL mode" if bootsel else "Rebooting device into normal mode")
        self.select_applet()
        self.send(0x1F, cla=0x80, p1=0x01 if bootsel else 0x00)

    # ========== PHY Configuration Methods ==========

    def get_phy(self) -> PhyData:
        """Read the PHY profile, raising an error if it cannot be read or decoded."""
        return self.phy(data=None)

    def set_phy(self, phy_data: PhyData) -> None:
        """Write physical configuration to the device.
        
        Args:
            phy_data: PhyData object containing the configuration to write.
        """
        data = phy_data.serialize()
        if data:
            self.phy(data=list(data))
            logger.debug(f"Wrote {len(data)} bytes of PHY configuration")
        else:
            logger.warning("No PHY data to write")

    def set_vidpid(self, vid: int, pid: int) -> None:
        """Set the USB Vendor ID and Product ID.
        
        Args:
            vid: USB Vendor ID (16-bit)
            pid: USB Product ID (16-bit)
        
        Note: Device needs to be rebooted for changes to take effect.
        """
        logger.debug(f"Setting VID:PID to {vid:04X}:{pid:04X}")
        phy = self.get_phy()
        phy.set_vidpid(vid, pid)
        self.set_phy(phy)

    def set_vidpid_from_vendor(self, vendor: Tuple[int, int]) -> None:
        """Set VID/PID from a predefined vendor tuple.
        
        Args:
            vendor: A tuple (vid, pid) from KnownVendor class.
        
        Example:
            pk.set_vidpid_from_vendor(KnownVendor.NITROKEY_FIDO2)
        """
        self.set_vidpid(vendor[0], vendor[1])

    def set_led_gpio(self, gpio: int) -> None:
        """Set the LED GPIO pin number.
        
        Args:
            gpio: GPIO pin number (0-255)
        """
        logger.debug(f"Setting LED GPIO to {gpio}")
        phy = self.get_phy()
        phy.led_gpio = gpio
        self.set_phy(phy)

    def set_led_brightness(self, brightness: int) -> None:
        """Set the LED brightness level.
        
        Args:
            brightness: Brightness level (0=off, 255=max)
        """
        logger.debug(f"Setting LED brightness to {brightness}")
        phy = self.get_phy()
        phy.led_brightness = brightness
        self.set_phy(phy)

    def set_led_driver(self, driver: int) -> None:
        """Set the LED driver type.
        
        Args:
            driver: One of PhyLedDriver values (PICO, PIMORONI, WS2812, CYW43, NEOPIXEL, NONE)
        """
        logger.debug(f"Setting LED driver to {driver}")
        phy = self.get_phy()
        phy.led_driver = driver
        self.set_phy(phy)

    def set_led(self, gpio: Optional[int] = None, brightness: Optional[int] = None,
                driver: Optional[int] = None) -> None:
        """Set LED configuration (GPIO, brightness, and/or driver).
        
        Args:
            gpio: GPIO pin number (optional)
            brightness: Brightness level (optional)
            driver: LED driver type from PhyLedDriver (optional)
        """
        phy = self.get_phy()
        phy.set_led(gpio=gpio, brightness=brightness, driver=driver)
        self.set_phy(phy)

    def set_phy_option(self, option: int, enabled: bool = True) -> None:
        """Set or clear a physical option flag.
        
        Args:
            option: One of PhyOpt values (WCID, DIMM, DISABLE_POWER_RESET, LED_STEADY)
            enabled: True to enable, False to disable
        """
        logger.debug(f"Setting PHY option {option} to {enabled}")
        phy = self.get_phy()
        phy.set_option(option, enabled)
        self.set_phy(phy)

    def set_led_dimmable(self, enabled: bool = True) -> None:
        """Enable or disable LED dimming.
        
        Args:
            enabled: True to enable dimming, False to disable
        """
        self.set_phy_option(PhyOpt.DIMM, enabled)

    def set_power_reset_disabled(self, disabled: bool = True) -> None:
        """Enable or disable power-cycle reset.
        
        Args:
            disabled: True to disable power-cycle reset, False to enable it
        """
        self.set_phy_option(PhyOpt.DISABLE_POWER_RESET, disabled)

    def set_led_steady(self, enabled: bool = True) -> None:
        """Enable or disable steady LED mode (always on).
        
        Args:
            enabled: True for steady LED, False for normal blinking
        """
        self.set_phy_option(PhyOpt.LED_STEADY, enabled)

    def set_presence_timeout(self, timeout: int) -> None:
        """Set the user presence button timeout.
        
        Args:
            timeout: Timeout in seconds (0 to disable)
        """
        logger.debug(f"Setting presence timeout to {timeout}s")
        phy = self.get_phy()
        phy.up_btn = timeout
        self.set_phy(phy)

    def set_usb_product_name(self, name: str) -> None:
        """Set the USB product name string.
        
        Args:
            name: Product name (max 14 characters, ASCII only)
        """
        if len(name) > 14:
            logger.warning(f"Product name '{name}' exceeds 14 chars, truncating")
            name = name[:14]
        logger.debug(f"Setting USB product name to '{name}'")
        phy = self.get_phy()
        phy.usb_product = name
        self.set_phy(phy)

    def set_curve_enabled(self, curve: int, enabled: bool = True) -> None:
        """Enable or disable a cryptographic curve.
        
        Args:
            curve: One of PhyCurve values
            enabled: True to enable, False to disable
        """
        logger.debug(f"Setting curve {curve} to {enabled}")
        phy = self.get_phy()
        phy.set_curve(curve, enabled)
        self.set_phy(phy)

    def enable_secp256k1(self, enabled: bool = True) -> None:
        """Enable or disable the secp256k1 curve (used by Bitcoin/Ethereum).
        
        Args:
            enabled: True to enable, False to disable
        
        Note: Some platforms (like Android) may not support this curve.
        """
        self.set_curve_enabled(PhyCurve.SECP256K1, enabled)
