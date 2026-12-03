# CiphraKey for Python

The source is available in [ByCzech/CiphraKey-Python](https://github.com/ByCzech/CiphraKey-Python).

Based on [pypicokey](https://github.com/polhenarejos/pypicokey) by Pol Henarejos.

## Introduction

The `ciphrakey` library communicates with compatible hardware security modules, FIDO2 devices and OpenPGP cards over PC/SC or direct USB.

## Install

```bash
python -m pip install .
```

Release builds take their version from the Git tag, for example `v1.3.2`
produces version `1.3.2`. Build a wheel and source distribution from the
tagged checkout with `python -m build`. The source distribution records the
version and can be used to build a wheel without Git metadata.

Direct USB access uses libusb 1.0.

- On Linux, use the libusb 1.0 runtime package from your distribution. On
  Debian, for example, `python3-usb` depends on `libusb-1.0-0`.
- On macOS, use the installed libusb 1.0 library, available from Homebrew.
- On Windows, `libusb-package` provides the DLL used by the PyUSB backend.

## Debian package

On Debian 13, with the build dependencies from `debian/control` installed
(including `python3-pycvc` from your package repository), build the binary
package with:

```bash
dpkg-buildpackage -us -uc -b
```

For a source package, create the upstream archive from the tag matching
`debian/changelog` and build it with `dpkg-buildpackage -us -uc -S`:

```bash
git archive --format=tar.gz --prefix=ciphrakey-1.3.2/ \
    --output=../ciphrakey_1.3.2.orig.tar.gz v1.3.2 -- . ':(exclude)debian'
dpkg-buildpackage -us -uc -S
```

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

On a transport failure during a command, the library closes the session and
raises `CiphraKeyOutcomeUnknownError` if the command may have reached the device.
Open a new session with the same serial number and read back the device state
when possible before deciding whether to repeat the command.

Set `CIPHRAKEY_LOG` to configure the log level.
