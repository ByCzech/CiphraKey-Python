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
```

Set `CIPHRAKEY_LOG` to configure the log level.
