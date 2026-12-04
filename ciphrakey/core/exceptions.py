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

class CiphraKeyError(Exception):
    pass

class CiphraKeyNotFoundError(CiphraKeyError):
    pass

class CiphraKeyInvalidStateError(CiphraKeyError):
    pass


class CiphraKeyAmbiguousDeviceError(CiphraKeyInvalidStateError):
    """More than one device matched the selection."""


class CiphraKeyOutcomeUnknownError(CiphraKeyInvalidStateError):
    """The device may have received a command without returning a usable response."""
