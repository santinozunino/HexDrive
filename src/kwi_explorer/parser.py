from __future__ import annotations

import hashlib
import bz2
import gzip
import json
import lzma
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

import py7zr
import zstandard
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


@dataclass(frozen=True)
class ContainerEntry:
    name: str
    size: int
    is_directory: bool


@dataclass(frozen=True)
class RpcuModule:
    name: str
    start: int
    size: int


@dataclass(frozen=True)
class FilesystemMatch:
    kind: str
    offset: int
    filesystem_start: int


@dataclass(frozen=True)
class EmbeddedContainer:
    offset: int
    format_name: str
    path: Path


@dataclass(frozen=True)
class Inspection:
    path: str
    size: int
    sha256: str
    magic_hex: str
    format_name: str
    entries: tuple[ContainerEntry, ...]
    model: str | None = None
    component_count: int | None = None
    payload_offset: int | None = None
    payload_size: int | None = None
    modules: tuple[RpcuModule, ...] = ()


def _format_name(path: Path) -> str:
    return detect_format(path)


def detect_format(path: Path) -> str:
    path = path.resolve()
    if not path.is_file():
        raise FileNotFoundError(path)

    with path.open("rb") as stream:
        magic = stream.read(16)

    if magic.startswith(b"RPCU"):
        return "RPCU firmware package"
    if magic.startswith(b"PK\x03\x04") or zipfile.is_zipfile(path):
        return "ZIP container"
    if magic.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip container"
    if magic.startswith(b"\x1f\x8b"):
        return "GZIP stream"
    if magic.startswith(b"BZh"):
        return "BZIP2 stream"
    if magic.startswith(b"\xfd7zXZ\x00"):
        return "XZ stream"
    if magic.startswith(b"\x28\xb5\x2f\xfd"):
        return "Zstandard stream"
    if magic.startswith(b"\x7fELF"):
        return "ELF firmware"
    if tarfile.is_tarfile(path):
        return "TAR archive"
    return "Unknown/custom update container"


def inspect(path: Path) -> Inspection:
    path = path.resolve()
    if not path.is_file():
        raise FileNotFoundError(path)

    digest = hashlib.sha256()
    with path.open("rb") as stream:
        magic = stream.read(16)
        stream.seek(0)
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

    entries: list[ContainerEntry] = []
    model: str | None = None
    component_count: int | None = None
    payload_offset: int | None = None
    payload_size: int | None = None
    modules: tuple[RpcuModule, ...] = ()

    if magic.startswith(b"RPCU"):
        with path.open("rb") as stream:
            stream.seek(8)
            declared_size = int.from_bytes(stream.read(4), "big")
            stream.seek(0x10)
            model_bytes = stream.read(13)
        modules = _rpcu_modules(path)
        component_count = len(modules)
        model = model_bytes.decode("ascii", errors="replace").rstrip("\0")
        payload_offset = 0x1000
        payload_size = max(0, declared_size - payload_offset)
        entries = [ContainerEntry("payload.bin", payload_size, False)]
        entries.extend(
            ContainerEntry(f"{index}_{module.name}.enc.bin", module.size, False)
            for index, module in enumerate(modules, 1)
        )
    elif zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            entries = [
                ContainerEntry(info.filename, info.file_size, info.is_dir())
                for info in archive.infolist()
            ]
    elif tarfile.is_tarfile(path):
        with tarfile.open(path) as archive:
            entries = [
                ContainerEntry(member.name, member.size, member.isdir())
                for member in archive.getmembers()
            ]

    return Inspection(
        path=str(path),
        size=path.stat().st_size,
        sha256=digest.hexdigest(),
        magic_hex=magic.hex(" "),
        format_name=_format_name(path),
        entries=tuple(entries),
        model=model,
        component_count=component_count,
        payload_offset=payload_offset,
        payload_size=payload_size,
        modules=modules,
    )


def extract(path: Path, destination: Path) -> tuple[Path, int]:
    path = path.resolve()
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)

    with path.open("rb") as stream:
        magic = stream.read(4)

    if magic == b"RPCU":
        _extract_rpcu(path, destination)
        return destination, 1

    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            _safe_extract_zip(archive, destination)
            return destination, len(archive.infolist())

    if tarfile.is_tarfile(path):
        with tarfile.open(path) as archive:
            _safe_extract_tar(archive, destination)
            return destination, len(archive.getmembers())

    raise ValueError("No supported container format detected")


def extract_update(path: Path, destination: Path) -> tuple[Path, int]:
    path = path.resolve()
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)

    format_name = detect_format(path)
    if format_name == "RPCU firmware package":
        _extract_rpcu(path, destination)
        extracted = 1
    elif format_name == "ZIP container":
        with zipfile.ZipFile(path) as archive:
            _safe_extract_zip(archive, destination)
            extracted = len(archive.infolist())
    elif format_name == "TAR archive":
        with tarfile.open(path) as archive:
            _safe_extract_tar(archive, destination)
            extracted = len(archive.getmembers())
    elif format_name == "7-Zip container":
        extracted = _extract_7z(path, destination)
    elif format_name in {
        "GZIP stream",
        "BZIP2 stream",
        "XZ stream",
        "Zstandard stream",
    }:
        extracted = _extract_compressed(path, destination, format_name)
    else:
        raw_target = destination / "raw.bin"
        _copy_range(path, raw_target, 0, path.stat().st_size)
        extracted = 1
        embedded_destination = destination / "_embedded"
        _, embedded_count = scan_embedded(path, embedded_destination)
        extracted += embedded_count

    for depth in range(8):
        nested = [
            file
            for file in sorted(destination.rglob("*"))
            if file.is_file()
            and file.name != "MANIFEST.txt"
            and file.name != "FILESYSTEM.txt"
        ]
        newly_extracted = 0
        for file in nested:
            nested_format = detect_format(file)
            if nested_format not in {
                "ZIP container",
                "TAR archive",
                "7-Zip container",
                "GZIP stream",
                "BZIP2 stream",
                "XZ stream",
                "Zstandard stream",
            }:
                continue
            nested_destination = destination / "_nested" / str(depth) / file.name
            nested_destination.mkdir(parents=True, exist_ok=True)
            _, count = extract_update(file, nested_destination)
            newly_extracted += count
        if newly_extracted == 0:
            break
        extracted += newly_extracted

    manifest = destination / "MANIFEST.txt"
    with manifest.open("a", encoding="utf-8") as output:
        output.write(f"# source={path}\n")
        output.write(f"# format={format_name}\n")
        output.write(f"# extracted_entries={extracted}\n")
    return destination, extracted


def scan_embedded(path: Path, destination: Path) -> tuple[Path, int]:
    path = path.resolve()
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)

    signatures = (
        (b"PK\x03\x04", "ZIP"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
        (b"\x1f\x8b", "GZIP"),
        (b"BZh", "BZIP2"),
        (b"\xfd7zXZ\x00", "XZ"),
        (b"\x28\xb5\x2f\xfd", "Zstandard"),
    )
    matches: list[EmbeddedContainer] = []
    seen: set[tuple[int, str]] = set()
    overlap = 16
    chunk_size = 1024 * 1024

    with path.open("rb") as stream:
        carry = b""
        absolute_offset = 0
        while chunk := stream.read(chunk_size):
            data = carry + chunk
            base = absolute_offset - len(carry)
            for signature, format_name in signatures:
                offset = data.find(signature)
                while offset >= 0:
                    absolute = base + offset
                    key = (absolute, format_name)
                    if absolute > 0 and key not in seen:
                        seen.add(key)
                        matches.append(
                            EmbeddedContainer(absolute, format_name, path)
                        )
                    offset = data.find(signature, offset + 1)
            carry = data[-overlap:]
            absolute_offset += len(chunk)

    extracted = 0
    for index, match in enumerate(matches[:128], 1):
        candidate = destination / f"{index:03d}_{match.format_name}.bin"
        _copy_range(path, candidate, match.offset, path.stat().st_size)
        if not _validate_embedded(candidate, match.format_name):
            candidate.unlink()
            continue
        nested_destination = destination / f"{index:03d}_extracted"
        nested_destination.mkdir(parents=True, exist_ok=True)
        _, count = extract_update(candidate, nested_destination)
        extracted += count

    manifest = destination / "EMBEDDED.txt"
    manifest.write_text(
        "\n".join(
            f"{match.offset},{match.format_name}"
            for match in matches[:128]
        )
        + "\n",
        encoding="utf-8",
    )
    return destination, extracted


def _validate_embedded(path: Path, format_name: str) -> bool:
    try:
        if format_name == "ZIP":
            return zipfile.is_zipfile(path)
        if format_name == "7-Zip":
            with path.open("rb") as stream:
                return stream.read(6) == b"7z\xbc\xaf\x27\x1c"
        if format_name == "GZIP":
            with gzip.open(path, "rb") as stream:
                stream.read(1)
        elif format_name == "BZIP2":
            with bz2.open(path, "rb") as stream:
                stream.read(1)
        elif format_name == "XZ":
            with lzma.open(path, "rb") as stream:
                stream.read(1)
        else:
            with path.open("rb") as source:
                with zstandard.ZstdDecompressor().stream_reader(source) as stream:
                    stream.read(1)
        return True
    except Exception:
        return False


def _extract_7z(path: Path, destination: Path) -> int:
    with py7zr.SevenZipFile(path, mode="r") as archive:
        entries = archive.list()
        for entry in entries:
            _safe_target(destination, entry.filename)
            if getattr(entry, "is_symlink", False):
                raise ValueError(
                    f"Symlink extraction is disabled: {entry.filename}"
                )
        archive.extractall(path=destination)
        return len(entries)


def _extract_compressed(
    path: Path, destination: Path, format_name: str
) -> int:
    target = destination / f"{path.name}.decompressed"
    if format_name == "GZIP stream":
        opener = gzip.open
    elif format_name == "BZIP2 stream":
        opener = bz2.open
    elif format_name == "XZ stream":
        opener = lzma.open
    else:
        decompressor = zstandard.ZstdDecompressor()
        with path.open("rb") as source, target.open("wb") as output:
            with decompressor.stream_reader(source) as reader:
                while chunk := reader.read(1024 * 1024):
                    output.write(chunk)
        return 1

    with opener(path, "rb") as source, target.open("wb") as output:
        while chunk := source.read(1024 * 1024):
            output.write(chunk)
    return 1


def _extract_rpcu(path: Path, destination: Path) -> None:
    with path.open("rb") as stream:
        stream.seek(8)
        declared_size = int.from_bytes(stream.read(4), "big")
        if declared_size != path.stat().st_size:
            raise ValueError(
                f"RPCU header size {declared_size} does not match file size "
                f"{path.stat().st_size}"
            )
        stream.seek(0x1000)
        target = destination / "payload.bin"
        with target.open("wb") as output:
            remaining = declared_size - 0x1000
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValueError("RPCU payload ended unexpectedly")
                output.write(chunk)
                remaining -= len(chunk)


def extract_rpcu_modules(path: Path, destination: Path) -> tuple[Path, int]:
    path = path.resolve()
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)

    modules = _rpcu_modules(path)
    manifest = destination / "MANIFEST.txt"
    with path.open("rb") as source, manifest.open("w", encoding="utf-8") as output:
        output.write(
            f"# {path.name} RPCU module carve\n"
            "# name,start_offset,size\n"
        )
        for index, module in enumerate(modules, 1):
            target = destination / f"{index}_{module.name}.enc.bin"
            source.seek(module.start)
            remaining = module.size
            with target.open("wb") as carved:
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError(
                            f"RPCU module {module.name} ended unexpectedly"
                        )
                    carved.write(chunk)
                    remaining -= len(chunk)
            output.write(
                f"{module.name},{module.start},{module.size}\n"
            )

    return destination, len(modules)


def _rpcu_modules(path: Path) -> tuple[RpcuModule, ...]:
    path = path.resolve()
    file_size = path.stat().st_size
    if file_size < 0x400:
        raise ValueError("RPCU header is truncated")

    with path.open("rb") as stream:
        header = stream.read(0x400)
    if header[:4] != b"RPCU":
        raise ValueError("Not an RPCU firmware package")

    declared_size = int.from_bytes(header[8:12], "big")
    if declared_size != file_size:
        raise ValueError(
            f"RPCU header size {declared_size} does not match file size {file_size}"
        )

    candidates: set[int] = set()
    for offset in range(0x200, 0x400 - 3):
        value = int.from_bytes(header[offset : offset + 4], "little")
        if (
            value > 0x1000
            and value < file_size
            and value % 0x100 == 0
            and file_size - value <= 4 * 1024 * 1024
        ):
            candidates.add(value)

    if len(candidates) < 4:
        raise ValueError("Could not discover four RPCU module boundaries")

    starts = [0x1000, *sorted(candidates)[-4:]]
    if starts != sorted(starts) or starts[-1] >= file_size:
        raise ValueError("RPCU module boundaries are not monotonic")

    names = ("CAN", "SYS", "MAIN", "UBOOT", "SECURELOADER")
    boundaries = [*starts, file_size]
    return tuple(
        RpcuModule(name, start, boundaries[index + 1] - start)
        for index, (name, start) in enumerate(zip(names, starts))
    )


def find_filesystem(source: Path) -> FilesystemMatch:
    source = source.resolve()
    if not source.is_file():
        raise FileNotFoundError(source)

    overlap = 1024
    chunk_size = 1024 * 1024
    with source.open("rb") as stream:
        carry = b""
        absolute_offset = 0
        while chunk := stream.read(chunk_size):
            data = carry + chunk
            base = absolute_offset - len(carry)

            for match in _find_ext4(data, base):
                return match
            for match in _find_squashfs(data, base):
                return match

            carry = data[-overlap:]
            absolute_offset += len(chunk)

    raise ValueError("No supported filesystem signature found")


def _find_ext4(data: bytes, base: int) -> tuple[FilesystemMatch, ...]:
    matches: list[FilesystemMatch] = []
    magic = b"\x53\xef"
    offset = data.find(magic)
    while offset >= 0:
        absolute = base + offset
        if absolute % 1024 == 0x38:
            matches.append(
                FilesystemMatch("ext4", absolute, absolute - 0x438)
            )
        offset = data.find(magic, offset + 1)
    return tuple(matches)


def _find_squashfs(data: bytes, base: int) -> tuple[FilesystemMatch, ...]:
    matches: list[FilesystemMatch] = []
    for magic, kind in ((b"hsqs", "squashfs"), (b"sqsh", "squashfs")):
        offset = data.find(magic)
        while offset >= 0:
            matches.append(
                FilesystemMatch(kind, base + offset, base + offset)
            )
            offset = data.find(magic, offset + 1)
    return tuple(sorted(matches, key=lambda match: match.offset))


def extract_until_filesystem(
    source: Path, destination: Path
) -> tuple[FilesystemMatch, Path, Path]:
    source = source.resolve()
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)

    scan_source = source
    with source.open("rb") as stream:
        magic = stream.read(2)
    if magic == b"\x1f\x8b":
        scan_source = destination / "decompressed.bin"
        with gzip.open(source, "rb") as input_stream, scan_source.open("wb") as output:
            while chunk := input_stream.read(1024 * 1024):
                output.write(chunk)

    match = find_filesystem(scan_source)
    prefix = destination / "prefix.bin"
    filesystem = destination / "filesystem.bin"
    _copy_range(scan_source, prefix, 0, match.filesystem_start)
    _copy_range(
        scan_source,
        filesystem,
        match.filesystem_start,
        scan_source.stat().st_size,
    )
    report = destination / "FILESYSTEM.txt"
    report.write_text(
        f"kind={match.kind}\n"
        f"offset={match.offset}\n"
        f"filesystem_start={match.filesystem_start}\n",
        encoding="utf-8",
    )
    return match, prefix, filesystem


def _copy_range(source: Path, destination: Path, start: int, end: int) -> None:
    with source.open("rb") as input_stream, destination.open("wb") as output:
        input_stream.seek(start)
        remaining = end - start
        while remaining:
            chunk = input_stream.read(min(1024 * 1024, remaining))
            if not chunk:
                raise ValueError("Source ended unexpectedly")
            output.write(chunk)
            remaining -= len(chunk)


def _safe_extract_zip(archive: zipfile.ZipFile, destination: Path) -> None:
    for member in archive.infolist():
        target = _safe_target(destination, member.filename)
        if member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as source, target.open("wb") as output:
                output.write(source.read())


def _safe_extract_tar(archive: tarfile.TarFile, destination: Path) -> None:
    for member in archive.getmembers():
        target = _safe_target(destination, member.name)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        elif member.isfile():
            target.parent.mkdir(parents=True, exist_ok=True)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError(f"Cannot read archive member: {member.name}")
            with source, target.open("wb") as output:
                output.write(source.read())


def _safe_target(destination: Path, member_name: str) -> Path:
    target = (destination / member_name).resolve()
    if destination != target and destination not in target.parents:
        raise ValueError(f"Unsafe archive path: {member_name}")
    return target


def decrypt_payload(
    source: Path,
    destination: Path,
    key_hex: str,
    iv_hex: str = "",
    *,
    remove_pkcs7_padding: bool = False,
) -> int:
    source = source.resolve()
    destination = destination.resolve()
    if not source.is_file():
        raise FileNotFoundError(source)

    try:
        key = bytes.fromhex(key_hex)
    except ValueError as error:
        raise ValueError("Key must contain hexadecimal bytes") from error
    if len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes (32 hex characters)")

    try:
        iv = bytes.fromhex(iv_hex) if iv_hex else b"\0" * 16
    except ValueError as error:
        raise ValueError("IV must contain hexadecimal bytes") from error
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be exactly 16 bytes (32 hex characters)")

    source_size = source.stat().st_size
    if source_size == 0 or source_size % 16:
        raise ValueError("Ciphertext size must be a non-zero multiple of 16 bytes")

    destination.parent.mkdir(parents=True, exist_ok=True)
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    written = 0
    pending = b""

    with source.open("rb") as input_stream, destination.open("wb") as output:
        while chunk := input_stream.read(1024 * 1024):
            if len(chunk) % 16:
                raise ValueError("Ciphertext read was not block-aligned")
            pending += decryptor.update(chunk)
            if len(pending) > 16:
                ready = pending[:-16]
                output.write(ready)
                written += len(ready)
                pending = pending[-16:]

        pending += decryptor.finalize()
        if remove_pkcs7_padding:
            unpadder = padding.PKCS7(128).unpadder()
            pending = unpadder.update(pending) + unpadder.finalize()
        output.write(pending)
        written += len(pending)

    return written


def inspection_json(inspection: Inspection) -> str:
    return json.dumps(
        {
            "path": inspection.path,
            "size": inspection.size,
            "sha256": inspection.sha256,
            "magic_hex": inspection.magic_hex,
            "format_name": inspection.format_name,
            "entries": [
                {
                    "name": entry.name,
                    "size": entry.size,
                    "is_directory": entry.is_directory,
                }
                for entry in inspection.entries
            ],
            "model": inspection.model,
            "component_count": inspection.component_count,
            "payload_offset": inspection.payload_offset,
            "payload_size": inspection.payload_size,
            "modules": [
                {
                    "name": module.name,
                    "start": module.start,
                    "size": module.size,
                }
                for module in inspection.modules
            ],
        },
        indent=2,
    )
