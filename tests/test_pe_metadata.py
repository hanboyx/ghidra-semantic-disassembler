#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.pe_metadata import parse_pe_metadata


def build_fixture() -> bytes:
    image_base = 0x140000000
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    coff = 0x84
    struct.pack_into("<HHIIIHH", data, coff, 0x8664, 1, 0x5F3759DF, 0, 0, 0xF0, 0x2022)
    optional = coff + 20
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<Q", data, optional + 24, image_base)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<H", data, optional + 70, 0x8140)
    struct.pack_into("<I", data, optional + 108, 16)
    directory = optional + 112
    struct.pack_into("<II", data, directory + 2 * 8, 0x1080, 0xC0)
    struct.pack_into("<II", data, directory + 9 * 8, 0x1020, 40)

    section = optional + 0xF0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", data, section + 8, 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)

    # PE32+ TLS directory and a terminated callback pointer array.
    struct.pack_into("<QQQQII", data, 0x220, 0, 0, 0, image_base + 0x1048, 0, 0)
    struct.pack_into("<QQ", data, 0x248, image_base + 0x1150, 0)

    # Minimal RCDATA resource tree: type 10 -> id 1 -> language 1033.
    resource = 0x280
    struct.pack_into("<HH", data, resource + 12, 0, 1)
    struct.pack_into("<II", data, resource + 16, 10, 0x80000020)
    struct.pack_into("<HH", data, resource + 0x20 + 12, 0, 1)
    struct.pack_into("<II", data, resource + 0x20 + 16, 1, 0x80000040)
    struct.pack_into("<HH", data, resource + 0x40 + 12, 0, 1)
    struct.pack_into("<II", data, resource + 0x40 + 16, 1033, 0x60)
    payload = b"CFGDATA"
    struct.pack_into("<IIII", data, resource + 0x60, 0x1120, len(payload), 0, 0)
    data[0x320:0x320 + len(payload)] = payload
    # Structurally valid Go 1.20+ pclntab header and independent build metadata.
    # marker. The detector must validate the header bytes, not only the magic.
    struct.pack_into("<I", data, 0x340, 0xFFFFFFF1)
    data[0x344:0x348] = b"\x00\x00\x01\x08"
    data[0x360:0x36C] = b"Go build ID:"
    data[0x380:0x38E] = b"\xff Go buildinf:"
    return bytes(data) + b"OVERLAY-DATA"


with tempfile.TemporaryDirectory() as folder:
    sample = Path(folder) / "fixture.exe"
    sample.write_bytes(build_fixture())
    result = parse_pe_metadata(sample)
    assert result["valid_pe"] is True
    assert result["architecture"] == "x86_64"
    assert result["format"] == "PE32+"
    assert result["image_base"] == "0x140000000"
    assert result["entry_point_va"] == "0x140001000"
    assert result["subsystem"] == "windows_console"
    assert "dynamic_base" in result["dll_characteristic_flags"]
    assert "nx_compat" in result["dll_characteristic_flags"]
    assert result["sections"][0]["name"] == ".text"
    assert isinstance(result["sections"][0]["entropy"], float)
    assert result["tls_callbacks"] == [{"index": 0, "va": "0x140001150", "rva": "0x1150"}]
    assert len(result["resources"]) == 1
    assert result["resources"][0]["type"] == "rcdata"
    assert result["resources"][0]["sha256"] == hashlib.sha256(b"CFGDATA").hexdigest()
    assert result["resources"][0]["preview_hex"] == b"CFGDATA".hex()
    assert result["overlay"]["present"] is True
    assert result["overlay"]["size"] == len(b"OVERLAY-DATA")
    assert result["overlay"]["sha256"] == hashlib.sha256(b"OVERLAY-DATA").hexdigest()
    go = result["toolchain_signals"]["go"]
    assert go["build_id_present"] is True
    assert go["build_info_present"] is True
    assert go["validated_pclntab_headers"][0]["version_family"] == "go1.20+"

    malformed_go = Path(folder) / "malformed-go.exe"
    malformed = bytearray(build_fixture())
    malformed[0x344:0x348] = b"NOPE"
    malformed[0x360:0x36C] = b"not a marker"
    malformed[0x380:0x38E] = b"not build info"
    malformed_go.write_bytes(malformed)
    malformed_result = parse_pe_metadata(malformed_go)
    assert malformed_result["toolchain_signals"]["go"]["validated_pclntab_headers"] == []
    assert malformed_result["toolchain_signals"]["go"]["build_id_present"] is False
    assert malformed_result["toolchain_signals"]["go"]["build_info_present"] is False

    invalid = Path(folder) / "invalid.bin"
    invalid.write_bytes(b"not a pe")
    failed = parse_pe_metadata(invalid)
    assert failed["valid_pe"] is False and failed["warnings"]

print("ok")
