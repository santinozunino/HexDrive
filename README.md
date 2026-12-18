# Universal Firmware Explorer

A cross-platform desktop scaffold for inspecting, extracting, and eventually
emulating Mazda `.kwi` firmware files. It is designed for lawful, personal
reverse engineering and entertainment use.

## Current capabilities

- Choose a `.kwi` file in a Qt GUI.
- Show file size, SHA-256, magic bytes, detected format, and archive entries.
- Extract safe ZIP and TAR containers.
- Recursively extract ZIP, TAR, 7-Zip, GZIP, BZIP2, XZ, and Zstandard
  update containers.
- Scan arbitrary binary files for embedded ZIP, 7-Zip, GZIP, BZIP2, XZ, and
  Zstandard containers.
- Detect RPCU firmware packages and stream their raw payload from offset `0x1000`.
- Carve all five RPCU modules (CAN, SYS, MAIN, UBOOT, SECURELOADER).
- Decrypt an extracted AES-128-CBC payload with a supplied key and optional IV.
- Detect ext4/squashfs boundaries and split a decrypted module into prefix and
  filesystem images without running a full Binwalk scan.
- Launch a decrypted firmware or filesystem image in QEMU with selectable
  architecture, machine, memory, optional kernel, and kernel arguments.
- Install QEMU through the detected official package manager from the GUI.
- Reject archive paths that escape the extraction directory.
- Provide an emulator tab that is intentionally disabled until a real sample
  reveals the firmware architecture and hardware interfaces.

## Run

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
kwi-explorer
```

On Windows, activate the environment with `.venv\Scripts\activate`.

## Build native executables

Linux:

```bash
./build-linux.sh
```

The Linux executable is written to `dist/linux/UniversalFirmwareExplorer`.

Windows (run from PowerShell):

```powershell
.\build-windows.ps1
```

The Windows executable is written to `dist\windows\UniversalFirmwareExplorer.exe`.

## Important limitation

A `.kwi` file may use a proprietary container format. Generic extraction can only
work when the file is ZIP, TAR, or another recognized format. A real sample is
needed to identify custom headers, compression, checksums, and firmware
architecture before a reliable extractor or emulator can be implemented.

The generic extractor handles standard automotive update containers and
recursively opens nested standard archives. Proprietary containers, encrypted
payloads, and brand-specific headers still require a format-specific parser.
The supplied RPCU package has a dedicated parser, but its AES key is not
contained in the file.

The supplied Mazda sample is an RPCU package. Its raw payload is
high-entropy and begins at offset `0x1000`; it is not yet possible to determine
whether it is encrypted, compressed, or both. The app extracts that payload
without pretending that the firmware is executable.

The public RPCU format documentation confirms that module payloads are
AES-128-CBC ciphertext. The AES key is stored inside the SoC TrustZone secure
element and is not present in the KWI file. The GUI decrypt option therefore
requires the 16-byte key supplied by an authorized Mazda service environment.
The IV is optional and defaults to 16 zero bytes. PKCS#7 stripping is optional
because some module images are exact block-sized payloads without padding.

Use **Extract modules** to carve the five module ciphertexts. Decrypt the
module you need, then use **Extract until filesystem** on the decrypted module
or a gzip stream. The app writes `prefix.bin`, `filesystem.bin`, and
`FILESYSTEM.txt`. It stops at the first ext4 or SquashFS signature instead of
running a full recursive Binwalk scan.

Install the appropriate QEMU system package (`qemu-system-arm`,
`qemu-system-aarch64`, `qemu-system-x86_64`, and so on), then use
**Emulate image**. QEMU is a generic CPU/machine emulator; Mazda hardware
peripherals, vehicle buses, and proprietary device trees are not reproduced
automatically.

The **Install QEMU** button detects Linux distro/version and CPU architecture,
uses apt for Ubuntu/Mint/Debian, dnf/yum for Fedora/RHEL, pacman for Arch,
zypper for openSUSE, apk for Alpine, Homebrew for macOS, and winget through
PowerShell for Windows. Linux privilege elevation uses Polkit (`pkexec`) when
available, otherwise `sudo -A`.
