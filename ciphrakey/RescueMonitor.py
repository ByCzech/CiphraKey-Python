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

from typing import Optional
import usb.core
import threading
import time
from .RescueCiphraKey import RescueCiphraKey

class RescueMonitorObserver:
    def __init__(self):
        pass

    def notifyObservers(self, actions: tuple[Optional[usb.core.Device], Optional[usb.core.Device]]):
        func = getattr(self, "update", None)
        if callable(func):
            func(actions)

    def on_connect(self, device: Optional[usb.core.Device]):
        self.notifyObservers((device, None))

    def on_disconnect(self, device: Optional[usb.core.Device]):
        self.notifyObservers((None, device))

class RescueMonitor:
    def __init__(self, device: RescueCiphraKey, cls_callback: RescueMonitorObserver,
                 interval=0.5, *, autostart=True):
        self._dev = device
        self._cls_callback = cls_callback
        self.interval = interval
        self._running = False
        self._device_present = False
        self._thread = None
        if autostart:
            self.start()

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        #if self._thread:
        #    self._thread.join()

    def _run(self):
        while self._running:
            device = self._dev.device
            if device is None:
                return
            dev = usb.core.find(backend=device.backend, idVendor=device.idVendor, idProduct=device.idProduct,
                                bus=device.bus, address=device.address)

            if dev is None:
                self._running = False
                self._device_present = False
                if self._cls_callback:
                    self._cls_callback.on_disconnect(device)
                return

            if not self._device_present:
                self._device_present = True
                if self._cls_callback:
                    self._cls_callback.on_connect(dev)

            time.sleep(self.interval)
