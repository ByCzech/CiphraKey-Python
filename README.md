# CiphraKey for Python

Based on [pypicokey](https://github.com/polhenarejos/pypicokey) by Pol Henarejos.

## Introduction

The `ciphrakey` library communicates with compatible hardware security modules, FIDO2 devices and OpenPGP cards over PC/SC or direct USB.

## Install

```bash
python -m pip install .
```

For direct USB, Linux and macOS use the system libusb 1.0 library. On Debian,
the `python3-usb` package depends on `libusb-1.0-0`. On macOS, libusb is
available from Homebrew. On Windows, `libusb-package` provides the DLL used
by the PyUSB backend.

## Usage

```python
from ciphrakey import CiphraKey
```

Set `CIPHRAKEY_LOG` to configure the log level.
