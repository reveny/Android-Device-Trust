#!/usr/bin/env python3
"""Read executable PT_LOAD CRCs, matching IntegritySignals.cpp; no config changes."""

import argparse
import json
import struct
import zipfile
import zlib


def executable_crc(data):
    if data[:4] != b"\x7fELF" or data[5] != 1:
        raise ValueError("Expected little-endian ELF")
    if data[4] == 2:
        offset = struct.unpack_from("<Q", data, 32)[0]
        size, count = struct.unpack_from("<HH", data, 54)
        for i in range(count):
            kind, flags, start, _, _, length, _, _ = struct.unpack_from(
                "<IIQQQQQQ", data, offset + i * size
            )
            if kind == 1 and flags & 1:
                return zlib.crc32(data[start : start + length]) & 0xFFFFFFFF
    elif data[4] == 1:
        offset = struct.unpack_from("<I", data, 28)[0]
        size, count = struct.unpack_from("<HH", data, 42)
        for i in range(count):
            kind, start, _, _, length, _, flags, _ = struct.unpack_from(
                "<IIIIIIII", data, offset + i * size
            )
            if kind == 1 and flags & 1:
                return zlib.crc32(data[start : start + length]) & 0xFFFFFFFF
    raise ValueError("No executable segment")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk")
    args = parser.parse_args()
    with zipfile.ZipFile(args.apk) as apk:
        values = {
            name.split("/")[1]: f"{executable_crc(apk.read(name)):08x}"
            for name in apk.namelist()
            if name.startswith("lib/") and name.endswith("/libdevicecheck.so")
        }
    if not values:
        raise SystemExit("No libdevicecheck.so in APK")
    print(json.dumps(values, indent=2))
    print("EXPECTED_TEXT_CRC32=" + ",".join(sorted(set(values.values()))))


if __name__ == "__main__":
    main()
