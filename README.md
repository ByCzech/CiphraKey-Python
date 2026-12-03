# CiphraKey for Python

The source is available in [ByCzech/CiphraKey-Python](https://github.com/ByCzech/CiphraKey-Python).

Based on [pypicokey](https://github.com/polhenarejos/pypicokey) by Pol Henarejos.

## Introduction

The `ciphrakey` library communicates with compatible hardware security modules, FIDO2 devices and OpenPGP cards over PC/SC or direct USB.

## Install

```bash
python -m pip install .
```

Direct USB access uses libusb 1.0.

- On Linux, use the libusb 1.0 runtime package from your distribution. On
  Debian, for example, `python3-usb` depends on `libusb-1.0-0`.
- On macOS, use the installed libusb 1.0 library, available from Homebrew.
- On Windows, `libusb-package` provides the DLL used by the PyUSB backend.

## Usage

```python
from ciphrakey import CiphraKey

key = CiphraKey(serial_number="0123456789ABCDEF")
try:
    print(key.secure_info())
finally:
    key.close()
```

The serial number is read from the Rescue applet. With no serial number, the
library requires a single matching key on the chosen transport. It tries
PC/SC first and falls back to USB if no PC/SC key matches.
Use `force_rescue=True` to search USB only, or `slot=N` to limit the search to a
specific PC/SC reader.

Set `CIPHRAKEY_LOG` to configure the log level.
