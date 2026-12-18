#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
if [[ ! -d .venv ]]; then
    uv venv .venv
fi
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m PyInstaller \
    --noconfirm \
    --clean \
    --onefile \
    --name UniversalFirmwareExplorer \
    --windowed \
    --collect-all PySide6 \
    --collect-all py7zr \
    --collect-all zstandard \
    build_entry.py

mkdir -p dist/linux
cp dist/UniversalFirmwareExplorer \
    dist/linux/UniversalFirmwareExplorer
