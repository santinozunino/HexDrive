from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import gzip
import py7zr
import zstandard
import tarfile
import zipfile

from kwi_explorer.parser import (
    decrypt_payload,
    extract,
    extract_update,
    extract_rpcu_modules,
    extract_until_filesystem,
    inspect,
    scan_embedded,
)
from kwi_explorer.emulator import (
    EmulatorConfig,
    LinuxPlatform,
    build_qemu_command,
    build_qemu_install_commands,
)


def test_inspect_and_extract_zip(tmp_path: Path) -> None:
    source = tmp_path / "sample.kwi"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("firmware.bin", b"\x00\x01")

    result = inspect(source)
    assert result.format_name == "ZIP container"
    assert result.entries[0].name == "firmware.bin"

    destination = tmp_path / "out"
    _, count = extract(source, destination)
    assert count == 1
    assert (destination / "firmware.bin").read_bytes() == b"\x00\x01"


def test_extract_rejects_unsafe_zip_path(tmp_path: Path) -> None:
    source = tmp_path / "unsafe.kwi"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("../escape.bin", b"bad")

    try:
        extract(source, tmp_path / "out")
    except ValueError as error:
        assert "Unsafe archive path" in str(error)
    else:
        raise AssertionError("unsafe archive path was accepted")


def test_inspect_and_extract_tar(tmp_path: Path) -> None:
    source = tmp_path / "sample.kwi"
    with tarfile.open(source, "w") as archive:
        payload = b"\x01\x02"
        member = tarfile.TarInfo("firmware.bin")
        member.size = len(payload)
        import io

        archive.addfile(member, io.BytesIO(payload))

    assert inspect(source).format_name == "TAR archive"
    destination = tmp_path / "out"
    _, count = extract(source, destination)
    assert count == 1
    assert (destination / "firmware.bin").read_bytes() == b"\x01\x02"


def test_inspect_and_extract_rpcu(tmp_path: Path) -> None:
    source = tmp_path / "sample.kwi"
    payload = b"\x11\x22\x33\x44"
    file_size = 0x6000
    header = bytearray(0x1000)
    header[:4] = b"RPCU"
    header[8:12] = file_size.to_bytes(4, "big")
    header[12:16] = (13).to_bytes(4, "big")
    header[16:29] = b"7000C0A-4A01\0"
    for offset, value in (
        (0x300, 0x3000),
        (0x304, 0x4000),
        (0x308, 0x5000),
        (0x30c, 0x5800),
    ):
        header[offset : offset + 4] = value.to_bytes(4, "little")
    source.write_bytes(header + b"\0" * (file_size - 0x1000))
    with source.open("r+b") as stream:
        stream.seek(0x1000)
        stream.write(payload)

    result = inspect(source)
    assert result.format_name == "RPCU firmware package"
    assert result.model == "7000C0A-4A01"
    assert result.component_count == 5
    assert result.payload_offset == 0x1000
    assert result.payload_size == file_size - 0x1000

    destination = tmp_path / "out"
    _, count = extract(source, destination)
    assert count == 1
    assert (destination / "payload.bin").read_bytes()[:4] == payload


def test_decrypt_payload_aes_cbc(tmp_path: Path) -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    plaintext = b"firmware payload"
    padded = plaintext + b"\x10" * (16 - len(plaintext) % 16)
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    source = tmp_path / "payload.bin"
    source.write_bytes(ciphertext)
    destination = tmp_path / "decrypted.bin"
    written = decrypt_payload(
        source,
        destination,
        key.hex(),
        iv.hex(),
        remove_pkcs7_padding=True,
    )

    assert written == len(plaintext)
    assert destination.read_bytes() == plaintext


def test_extract_rpcu_modules(tmp_path: Path) -> None:
    source = tmp_path / "sample.kwi"
    file_size = 0x6000
    header = bytearray(0x400)
    header[:4] = b"RPCU"
    header[8:12] = file_size.to_bytes(4, "big")
    for offset, value in (
        (0x300, 0x3000),
        (0x304, 0x4000),
        (0x308, 0x5000),
        (0x30c, 0x5800),
    ):
        header[offset : offset + 4] = value.to_bytes(4, "little")
    source.write_bytes(header + b"A" * (file_size - 0x400))

    destination = tmp_path / "modules"
    _, count = extract_rpcu_modules(source, destination)
    assert count == 5
    assert (destination / "1_CAN.enc.bin").stat().st_size == 0x2000
    assert (destination / "2_SYS.enc.bin").stat().st_size == 0x1000
    assert (destination / "5_SECURELOADER.enc.bin").stat().st_size == 0x800


def test_extract_until_filesystem(tmp_path: Path) -> None:
    source = tmp_path / "module.bin"
    prefix = b"P" * 0x400
    ext4 = bytearray(0x1000)
    ext4[0x438] = 0x53
    ext4[0x439] = 0xef
    source.write_bytes(prefix + ext4)

    destination = tmp_path / "filesystem"
    match, prefix_file, filesystem_file = extract_until_filesystem(
        source, destination
    )
    assert match.kind == "ext4"
    assert match.filesystem_start == 0x400
    assert prefix_file.read_bytes() == prefix
    assert filesystem_file.read_bytes() == ext4


def test_extract_until_filesystem_from_gzip(tmp_path: Path) -> None:
    source = tmp_path / "module.gz"
    prefix = b"P" * 0x400
    ext4 = bytearray(0x1000)
    ext4[0x438] = 0x53
    ext4[0x439] = 0xef
    with gzip.open(source, "wb") as output:
        output.write(prefix + ext4)

    destination = tmp_path / "filesystem"
    match, prefix_file, filesystem_file = extract_until_filesystem(
        source, destination
    )
    assert match.kind == "ext4"
    assert match.filesystem_start == 0x400
    assert prefix_file.read_bytes() == prefix
    assert filesystem_file.read_bytes() == ext4


def test_extract_update_recursively(tmp_path: Path) -> None:
    source = tmp_path / "update.bin"
    inner = tmp_path / "inner.zip"
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("firmware.bin", b"\x01\x02")
    with gzip.open(source, "wb") as output:
        output.write(inner.read_bytes())

    destination = tmp_path / "out"
    _, count = extract_update(source, destination)
    assert count >= 2
    assert (destination / "update.bin.decompressed").is_file()
    assert any(
        file.name == "firmware.bin"
        for file in destination.rglob("firmware.bin")
    )


def test_extract_update_7z_and_zstd(tmp_path: Path) -> None:
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"\x01\x02")
    archive_path = tmp_path / "update.7z"
    with py7zr.SevenZipFile(archive_path, "w") as archive:
        archive.write(payload, "firmware.bin")

    destination = tmp_path / "7z"
    _, count = extract_update(archive_path, destination)
    assert count == 1
    assert (destination / "firmware.bin").read_bytes() == b"\x01\x02"

    zstd_path = tmp_path / "update.zst"
    zstd_path.write_bytes(zstandard.ZstdCompressor().compress(b"\x03\x04"))
    zstd_destination = tmp_path / "zstd"
    _, count = extract_update(zstd_path, zstd_destination)
    assert count == 1
    assert (zstd_destination / "update.zst.decompressed").read_bytes() == b"\x03\x04"


def test_scan_embedded_zip(tmp_path: Path) -> None:
    source = tmp_path / "update.bin"
    archive = tmp_path / "inner.zip"
    with zipfile.ZipFile(archive, "w") as output:
        output.writestr("firmware.bin", b"\x01\x02")
    source.write_bytes(b"\x00" * 64 + archive.read_bytes())

    destination = tmp_path / "embedded"
    _, count = scan_embedded(source, destination)
    assert count >= 1
    assert any(
        file.name == "firmware.bin"
        for file in destination.rglob("firmware.bin")
    )


def test_extract_update_unknown_file(tmp_path: Path) -> None:
    source = tmp_path / "proprietary.bin"
    source.write_bytes(b"PROPRIETARY\x00\x01")
    destination = tmp_path / "out"
    _, count = extract_update(source, destination)
    assert count == 1
    assert (destination / "raw.bin").read_bytes() == source.read_bytes()


def test_build_qemu_command(tmp_path: Path) -> None:
    image = tmp_path / "firmware.bin"
    image.write_bytes(b"\x00")
    config = EmulatorConfig(
        architecture="arm",
        image=image,
        qemu_executable="/usr/bin/qemu-system-arm",
    )
    command = build_qemu_command(config)
    assert command[0] == "/usr/bin/qemu-system-arm"
    assert "-machine" in command
    assert "virt" in command
    assert f"file={image},format=raw,if=none,id=firmware" in command


def test_build_qemu_install_commands_for_ubuntu(monkeypatch) -> None:
    monkeypatch.setattr(
        "kwi_explorer.emulator.shutil.which",
        lambda name: {
            "pkexec": "/usr/bin/pkexec",
            "apt-get": "/usr/bin/apt-get",
        }.get(name),
    )
    platform = LinuxPlatform(
        distro_id="ubuntu",
        version="24.04",
        id_like=("debian",),
        architecture="x86_64",
    )
    commands = build_qemu_install_commands(
        system="linux",
        linux_platform=platform,
    )
    assert commands[0][:3] == ["pkexec", "/usr/bin/apt-get", "update"]
    assert commands[1][-1] == "qemu-system"


def test_build_qemu_install_commands_for_mint(monkeypatch) -> None:
    monkeypatch.setattr(
        "kwi_explorer.emulator.shutil.which",
        lambda name: {
            "pkexec": "/usr/bin/pkexec",
            "apt-get": "/usr/bin/apt-get",
        }.get(name),
    )
    platform = LinuxPlatform(
        distro_id="linuxmint",
        version="22",
        id_like=("ubuntu", "debian"),
        architecture="x86_64",
    )
    commands = build_qemu_install_commands(
        system="linux",
        linux_platform=platform,
    )
    assert commands[1][-1] == "qemu-system"


def test_build_qemu_install_commands_for_windows(monkeypatch) -> None:
    monkeypatch.setattr(
        "kwi_explorer.emulator.shutil.which",
        lambda name: {
            "powershell.exe": "C:/Windows/System32/WindowsPowerShell/"
            "v1.0/powershell.exe",
        }.get(name),
    )
    commands = build_qemu_install_commands(system="win32")
    assert commands[0][0].endswith("powershell.exe")
    assert "winget install" in commands[0][-1]
    assert "SoftwareFreedomConservancy.QEMU" in commands[0][-1]
