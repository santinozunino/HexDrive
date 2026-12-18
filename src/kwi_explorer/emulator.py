from __future__ import annotations

import shutil
import os
import platform
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


ARCHITECTURES = {
    "arm": ("qemu-system-arm", "virt", "virtio-blk-device"),
    "aarch64": ("qemu-system-aarch64", "virt", "virtio-blk-device"),
    "x86_64": ("qemu-system-x86_64", "pc", "virtio-blk-pci"),
    "mips": ("qemu-system-mips", "malta", "virtio-blk-pci"),
    "mipsel": ("qemu-system-mipsel", "malta", "virtio-blk-pci"),
    "riscv64": ("qemu-system-riscv64", "virt", "virtio-blk-device"),
}


@dataclass(frozen=True)
class EmulatorConfig:
    architecture: str
    image: Path
    machine: str = ""
    memory_mb: int = 1024
    kernel: Path | None = None
    append: str = ""
    qemu_executable: str = ""


@dataclass(frozen=True)
class LinuxPlatform:
    distro_id: str
    version: str
    id_like: tuple[str, ...]
    architecture: str


def build_qemu_command(config: EmulatorConfig) -> list[str]:
    try:
        executable_name, default_machine, device = ARCHITECTURES[
            config.architecture
        ]
    except KeyError as error:
        raise ValueError(
            f"Unsupported architecture: {config.architecture}"
        ) from error

    image = config.image.resolve()
    if not image.is_file():
        raise FileNotFoundError(image)
    if config.memory_mb <= 0:
        raise ValueError("Memory must be greater than zero")

    executable = config.qemu_executable or shutil.which(executable_name)
    if not executable:
        raise RuntimeError(
            f"{executable_name} was not found. Install QEMU for "
            f"{config.architecture}."
        )

    command = [
        executable,
        "-machine",
        config.machine or default_machine,
        "-m",
        str(config.memory_mb),
        "-nographic",
        "-snapshot",
        "-drive",
        f"file={image},format=raw,if=none,id=firmware",
        "-device",
        f"{device},drive=firmware",
    ]

    if config.kernel:
        kernel = config.kernel.resolve()
        if not kernel.is_file():
            raise FileNotFoundError(kernel)
        command.extend(["-kernel", str(kernel)])
        if config.append:
            command.extend(["-append", config.append])

    return command


def launch_qemu(config: EmulatorConfig, log_path: Path) -> subprocess.Popen:
    command = build_qemu_command(config)
    log_path = log_path.resolve()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log = log_path.open("wb")
    try:
        process_kwargs = {
            "stdout": log,
            "stderr": subprocess.STDOUT,
        }
        if os.name == "nt":
            process_kwargs["creationflags"] = (
                subprocess.CREATE_NEW_PROCESS_GROUP
            )
        else:
            process_kwargs["start_new_session"] = True
        process = subprocess.Popen(command, **process_kwargs)
    except Exception:
        log.close()
        raise
    log.close()
    return process


def detect_linux_platform(
    os_release_path: Path = Path("/etc/os-release"),
) -> LinuxPlatform:
    values: dict[str, str] = {}
    with os_release_path.open(encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key] = value.strip().strip('"')

    distro_id = values.get("ID", "unknown").lower()
    version = values.get("VERSION_ID", "unknown")
    id_like = tuple(
        value.lower()
        for value in values.get("ID_LIKE", "").split()
    )
    return LinuxPlatform(
        distro_id=distro_id,
        version=version,
        id_like=id_like,
        architecture=platform.machine().lower(),
    )


def build_qemu_install_commands(
    *,
    system: str | None = None,
    linux_platform: LinuxPlatform | None = None,
) -> list[list[str]]:
    system = system or sys.platform

    if system == "win32" or system.startswith("win"):
        powershell = shutil.which("powershell.exe") or shutil.which("pwsh")
        if not powershell:
            raise RuntimeError("PowerShell was not found")
        command = (
            "winget install --id SoftwareFreedomConservancy.QEMU "
            "--exact --accept-package-agreements "
            "--accept-source-agreements"
        )
        return [[powershell, "-NoProfile", "-ExecutionPolicy", "Bypass",
                 "-Command", command]]

    if system == "darwin":
        brew = shutil.which("brew")
        if not brew:
            raise RuntimeError("Homebrew was not found")
        return [[brew, "install", "qemu"]]

    if not system.startswith("linux"):
        raise RuntimeError(f"Unsupported operating system: {system}")

    linux_platform = linux_platform or detect_linux_platform()
    distro = linux_platform.distro_id
    families = {distro, *linux_platform.id_like}
    privilege = "pkexec" if shutil.which("pkexec") else "sudo"
    privilege_command = (
        [privilege]
        if privilege == "pkexec"
        else ["sudo", "-A"]
    )

    if "debian" in families or "ubuntu" in families:
        apt = shutil.which("apt-get")
        if not apt:
            raise RuntimeError("apt-get was not found")
        return [
            [*privilege_command, apt, "update"],
            [*privilege_command, apt, "install", "-y", "qemu-system"],
        ]

    if "fedora" in families or "rhel" in families:
        dnf = shutil.which("dnf") or shutil.which("yum")
        if not dnf:
            raise RuntimeError("dnf or yum was not found")
        return [[*privilege_command, dnf, "install", "-y", "qemu"]]

    if "arch" in families:
        pacman = shutil.which("pacman")
        if not pacman:
            raise RuntimeError("pacman was not found")
        return [
            [*privilege_command, pacman, "-S", "--needed", "--noconfirm",
             "qemu-full"]
        ]

    if "suse" in families:
        zypper = shutil.which("zypper")
        if not zypper:
            raise RuntimeError("zypper was not found")
        return [
            [*privilege_command, zypper, "--non-interactive", "install",
             "qemu"]
        ]

    if "alpine" in families:
        apk = shutil.which("apk")
        if not apk:
            raise RuntimeError("apk was not found")
        packages = [
            "qemu-system-x86_64",
            "qemu-system-aarch64",
            "qemu-system-arm",
            "qemu-system-mips",
            "qemu-system-riscv64",
        ]
        return [[*privilege_command, apk, "add", *packages]]

    raise RuntimeError(
        f"Unsupported Linux distribution: {distro} "
        f"(version {linux_platform.version})"
    )


def install_qemu() -> str:
    output: list[str] = []
    for command in build_qemu_install_commands():
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
        )
        output.append(result.stdout)
        output.append(result.stderr)
        if result.returncode != 0:
            raise RuntimeError(
                f"QEMU installation command failed ({result.returncode}): "
                f"{' '.join(command)}\n{result.stderr.strip()}"
            )
    return "\n".join(text for text in output if text).strip()
