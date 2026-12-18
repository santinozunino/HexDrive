$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command py -ErrorAction SilentlyContinue)) {
    throw "Python launcher 'py' was not found. Install Python 3.11+ from python.org."
}

if (-not (Test-Path ".venv")) {
    py -3 -m venv .venv
}

& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -e ".[dev]"
& .\.venv\Scripts\python.exe -m PyInstaller `
    --noconfirm `
    --clean `
    --name UniversalFirmwareExplorer `
    --windowed `
    --collect-all PySide6 `
    --collect-all py7zr `
    --collect-all zstandard `
    build_entry.py

New-Item -ItemType Directory -Force dist\windows | Out-Null
Copy-Item -Force `
    dist\UniversalFirmwareExplorer\UniversalFirmwareExplorer.exe `
    dist\windows\UniversalFirmwareExplorer.exe
