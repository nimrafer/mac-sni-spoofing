# macOS Port

This folder is a macOS-compatible port of the original Windows version.

## What changed

- Replaced Windows-only `pydivert`/WinDivert interception with Scapy-based packet sniff/send for macOS.
- Kept the original TCP state and fake TLS ClientHello injection flow (`wrong_seq` method).
- Added macOS-compatible TCP keepalive handling (`TCP_KEEPALIVE` fallback).
- Added helper scripts for run/build on macOS.

## Requirements

- macOS
- Python 3.10+
- `sudo` privileges (raw packet sniff/send)

## Quick run

```bash
cd mac
./run.sh
```

## Build standalone binary (optional)

```bash
cd mac
./build_macos.sh
sudo ./dist/sni-spoof-mac
```

`config.json` is read from the same folder as the script/binary.
