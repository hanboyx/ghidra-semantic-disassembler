#!/usr/bin/env python3
"""Bounded, dependency-free PE metadata extraction for static corpus exports.

This module deliberately does not disassemble code.  It reads only structural
PE fields that Ghidra's function exporter does not expose consistently.  Raw
resource and overlay payloads are never returned; callers receive hashes,
entropy, sizes, and a short hexadecimal preview instead.
"""
from __future__ import annotations

import hashlib
import math
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


MAX_FILE_SIZE = 1024 * 1024 * 1024
MAX_RESOURCE_NODES = 4096
MAX_RESOURCE_DEPTH = 8
MAX_TLS_CALLBACKS = 256
PREVIEW_BYTES = 64
GO_PCLNTAB_MAGICS = {
    0xFFFFFFFB: "go1.2-1.15",
    0xFFFFFFFA: "go1.16-1.17",
    0xFFFFFFF0: "go1.18-1.19",
    0xFFFFFFF1: "go1.20+",
}

MACHINES = {
    0x014C: "x86",
    0x0200: "ia64",
    0x8664: "x86_64",
    0x01C0: "arm",
    0x01C4: "armv7",
    0xAA64: "arm64",
}
SUBSYSTEMS = {
    0: "unknown", 1: "native", 2: "windows_gui", 3: "windows_console",
    5: "os2_console", 7: "posix_console", 9: "windows_ce_gui",
    10: "efi_application", 11: "efi_boot_service_driver",
    12: "efi_runtime_driver", 13: "efi_rom", 14: "xbox",
    16: "windows_boot_application",
}
DLL_CHARACTERISTICS = {
    0x0020: "high_entropy_va", 0x0040: "dynamic_base", 0x0080: "force_integrity",
    0x0100: "nx_compat", 0x0200: "no_isolation", 0x0400: "no_seh",
    0x0800: "no_bind", 0x1000: "appcontainer", 0x2000: "wdm_driver",
    0x4000: "guard_cf", 0x8000: "terminal_server_aware",
}
COFF_CHARACTERISTICS = {
    0x0002: "executable_image", 0x0020: "large_address_aware", 0x0100: "32bit_machine",
    0x0200: "debug_stripped", 0x1000: "system", 0x2000: "dll",
    0x4000: "uniprocessor_only",
}
SECTION_CHARACTERISTICS = {
    0x00000020: "code", 0x00000040: "initialized_data", 0x00000080: "uninitialized_data",
    0x02000000: "discardable", 0x04000000: "not_cached", 0x08000000: "not_paged",
    0x10000000: "shared", 0x20000000: "execute", 0x40000000: "read", 0x80000000: "write",
}
RESOURCE_TYPES = {
    1: "cursor", 2: "bitmap", 3: "icon", 4: "menu", 5: "dialog", 6: "string",
    7: "fontdir", 8: "font", 9: "accelerator", 10: "rcdata", 11: "messagetable",
    12: "group_cursor", 14: "group_icon", 16: "version", 17: "dlginclude",
    19: "plugplay", 20: "vxd", 21: "anicursor", 22: "aniicon", 23: "html",
    24: "manifest",
}


class PEFormatError(ValueError):
    pass


def _u16(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise PEFormatError("truncated uint16 at file offset 0x%x" % offset)
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise PEFormatError("truncated uint32 at file offset 0x%x" % offset)
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data: bytes, offset: int) -> int:
    if offset < 0 or offset + 8 > len(data):
        raise PEFormatError("truncated uint64 at file offset 0x%x" % offset)
    return struct.unpack_from("<Q", data, offset)[0]


def _hex(value: int) -> str:
    return "0x%x" % max(0, int(value))


def _flags(value: int, table: Dict[int, str]) -> List[str]:
    return [name for bit, name in sorted(table.items()) if value & bit]


def _entropy(blob: bytes) -> float:
    if not blob:
        return 0.0
    size = float(len(blob))
    return round(-sum((count / size) * math.log(count / size, 2) for count in Counter(blob).values()), 4)


def _blob_facts(blob: bytes) -> Dict[str, Any]:
    return {
        "sha256": hashlib.sha256(blob).hexdigest(),
        "entropy": _entropy(blob),
        "preview_hex": blob[:PREVIEW_BYTES].hex(),
        "preview_truncated": len(blob) > PREVIEW_BYTES,
    }


def _scan_go_toolchain(data: bytes) -> Dict[str, Any]:
    """Find bounded, structurally validated Go file-level signals.

    The pclntab header validation mirrors Go's debug/gosym checks: magic,
    two zero padding bytes, valid PC quantum, and 32/64-bit pointer size.
    This scan is format-independent, so it remains useful for ELF samples.
    """
    headers = []
    for magic, version in GO_PCLNTAB_MAGICS.items():
        for endian in ("little", "big"):
            needle = magic.to_bytes(4, endian)
            start = 0
            while len(headers) < 8:
                offset = data.find(needle, start)
                if offset < 0:
                    break
                start = offset + 1
                if (
                    offset + 8 <= len(data) and data[offset + 4:offset + 6] == b"\x00\x00"
                    and data[offset + 6] in (1, 2, 4) and data[offset + 7] in (4, 8)
                ):
                    headers.append({
                        "file_offset": _hex(offset), "magic": _hex(magic),
                        "version_family": version, "endianness": endian,
                        "pc_quantum": data[offset + 6], "pointer_size": data[offset + 7],
                    })
            if len(headers) >= 8:
                break
    build_id_markers = (b"Go build ID:", b"go:buildid")
    # debug/buildinfo's format-independent magic. Unlike the linker build-ID
    # note, this is present in both PE and ELF Go executables.
    build_info_magic = b"\xff Go buildinf:"
    return {
        "build_id_present": any(marker in data for marker in build_id_markers),
        "build_info_present": build_info_magic in data,
        "validated_pclntab_headers": headers,
        "scan_bounded": True,
        "max_reported_pclntab_headers": 8,
    }


def _timestamp(value: int) -> Optional[str]:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        return None


def _rva_to_offset(rva: int, sections: Sequence[Dict[str, Any]], size_headers: int, file_size: int) -> Optional[int]:
    if 0 <= rva < min(size_headers, file_size):
        return rva
    for section in sections:
        start = int(section["virtual_address_int"])
        span = max(int(section["virtual_size"]), int(section["raw_size"]))
        if start <= rva < start + span:
            delta = rva - start
            if delta >= int(section["raw_size"]):
                return None
            offset = int(section["raw_offset"]) + delta
            return offset if 0 <= offset < file_size else None
    return None


def _resource_name(data: bytes, base: int, raw: int) -> Any:
    if not raw & 0x80000000:
        return raw
    offset = base + (raw & 0x7FFFFFFF)
    length = _u16(data, offset)
    end = offset + 2 + length * 2
    if end > len(data):
        raise PEFormatError("truncated resource name")
    return data[offset + 2:end].decode("utf-16le", errors="replace")


def _resource_label(value: Any, depth: int) -> Any:
    if depth == 0 and isinstance(value, int):
        return RESOURCE_TYPES.get(value, "type_%d" % value)
    return value


def _parse_resources(
    data: bytes,
    resource_rva: int,
    resource_size: int,
    sections: Sequence[Dict[str, Any]],
    size_headers: int,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    base = _rva_to_offset(resource_rva, sections, size_headers, len(data))
    if base is None or resource_size <= 0:
        return [], []
    output: List[Dict[str, Any]] = []
    warnings: List[str] = []
    visited = set()
    node_count = [0]

    def walk(relative: int, path: List[Any], depth: int) -> None:
        if depth > MAX_RESOURCE_DEPTH or node_count[0] >= MAX_RESOURCE_NODES:
            warnings.append("resource traversal limit reached")
            return
        directory = base + relative
        if directory in visited:
            warnings.append("resource directory cycle detected at 0x%x" % directory)
            return
        visited.add(directory)
        named = _u16(data, directory + 12)
        ids = _u16(data, directory + 14)
        count = min(named + ids, MAX_RESOURCE_NODES - node_count[0])
        for index in range(count):
            entry = directory + 16 + index * 8
            raw_name = _u32(data, entry)
            child = _u32(data, entry + 4)
            name = _resource_label(_resource_name(data, base, raw_name), depth)
            next_path = path + [name]
            node_count[0] += 1
            if child & 0x80000000:
                walk(child & 0x7FFFFFFF, next_path, depth + 1)
                continue
            data_entry = base + child
            payload_rva = _u32(data, data_entry)
            payload_size = _u32(data, data_entry + 4)
            codepage = _u32(data, data_entry + 8)
            payload_offset = _rva_to_offset(payload_rva, sections, size_headers, len(data))
            if payload_offset is None or payload_offset + payload_size > len(data):
                warnings.append("resource payload outside file at RVA %s" % _hex(payload_rva))
                continue
            payload = data[payload_offset:payload_offset + payload_size]
            output.append({
                "type": next_path[0] if next_path else "unknown",
                "path": next_path,
                "rva": _hex(payload_rva),
                "file_offset": _hex(payload_offset),
                "size": payload_size,
                "codepage": codepage,
                **_blob_facts(payload),
            })

    try:
        walk(0, [], 0)
    except PEFormatError as exc:
        warnings.append(str(exc))
    output.sort(key=lambda item: (str(item.get("type")), str(item.get("path")), item.get("rva", "")))
    return output, sorted(set(warnings))


def _parse_tls_callbacks(
    data: bytes,
    tls_rva: int,
    is_pe_plus: bool,
    image_base: int,
    sections: Sequence[Dict[str, Any]],
    size_headers: int,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    offset = _rva_to_offset(tls_rva, sections, size_headers, len(data))
    if offset is None:
        return [], ["TLS directory RVA does not map to file data"]
    pointer_size = 8 if is_pe_plus else 4
    callback_field = offset + (24 if is_pe_plus else 12)
    try:
        callbacks_va = _u64(data, callback_field) if is_pe_plus else _u32(data, callback_field)
    except PEFormatError as exc:
        return [], [str(exc)]
    if not callbacks_va:
        return [], []
    callbacks_rva = callbacks_va - image_base if callbacks_va >= image_base else callbacks_va
    callback_offset = _rva_to_offset(callbacks_rva, sections, size_headers, len(data))
    if callback_offset is None:
        return [], ["TLS callback array does not map to file data"]
    callbacks: List[Dict[str, Any]] = []
    warnings: List[str] = []
    for index in range(MAX_TLS_CALLBACKS):
        position = callback_offset + index * pointer_size
        try:
            va = _u64(data, position) if is_pe_plus else _u32(data, position)
        except PEFormatError:
            warnings.append("TLS callback array is truncated")
            break
        if va == 0:
            break
        rva = va - image_base if va >= image_base else va
        callbacks.append({"index": index, "va": _hex(va), "rva": _hex(rva)})
    else:
        warnings.append("TLS callback count limit reached")
    return callbacks, warnings


def parse_pe_metadata(path: Path) -> Dict[str, Any]:
    """Return bounded PE structure facts. Invalid files produce a safe result."""
    sample = Path(path)
    result: Dict[str, Any] = {
        "parser": "stdlib-pe-metadata-v1",
        "valid_pe": False,
        "file_size": sample.stat().st_size if sample.exists() else 0,
        "warnings": [],
        "sections": [],
        "resources": [],
        "tls_callbacks": [],
        "overlay": {"present": False, "size": 0},
        "toolchain_signals": {},
    }
    try:
        if not sample.is_file():
            raise PEFormatError("sample is not a regular file")
        if result["file_size"] > MAX_FILE_SIZE:
            raise PEFormatError("file exceeds bounded PE parser limit")
        data = sample.read_bytes()
        result["toolchain_signals"] = {"go": _scan_go_toolchain(data)}
        if len(data) < 64 or data[:2] != b"MZ":
            raise PEFormatError("missing DOS MZ signature")
        pe_offset = _u32(data, 0x3C)
        if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise PEFormatError("missing or truncated PE signature")

        coff = pe_offset + 4
        machine = _u16(data, coff)
        section_count = _u16(data, coff + 2)
        timestamp = _u32(data, coff + 4)
        optional_size = _u16(data, coff + 16)
        coff_chars = _u16(data, coff + 18)
        optional = coff + 20
        if optional + optional_size > len(data):
            raise PEFormatError("truncated optional header")
        magic = _u16(data, optional)
        if magic not in (0x10B, 0x20B):
            raise PEFormatError("unsupported optional header magic 0x%x" % magic)
        is_pe_plus = magic == 0x20B
        image_base = _u64(data, optional + 24) if is_pe_plus else _u32(data, optional + 28)
        entry_rva = _u32(data, optional + 16)
        size_image = _u32(data, optional + 56)
        size_headers = _u32(data, optional + 60)
        checksum = _u32(data, optional + 64)
        subsystem = _u16(data, optional + 68)
        dll_chars = _u16(data, optional + 70)
        directory_count = _u32(data, optional + (108 if is_pe_plus else 92))
        directory_start = optional + (112 if is_pe_plus else 96)
        max_directories = max(0, (optional + optional_size - directory_start) // 8)
        directories = []
        for index in range(min(directory_count, max_directories, 16)):
            directories.append((_u32(data, directory_start + index * 8), _u32(data, directory_start + index * 8 + 4)))

        section_table = optional + optional_size
        if section_count > 1024 or section_table + section_count * 40 > len(data):
            raise PEFormatError("invalid or truncated section table")
        sections: List[Dict[str, Any]] = []
        for index in range(section_count):
            offset = section_table + index * 40
            name = data[offset:offset + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
            virtual_size = _u32(data, offset + 8)
            virtual_address = _u32(data, offset + 12)
            raw_size = _u32(data, offset + 16)
            raw_offset = _u32(data, offset + 20)
            characteristics = _u32(data, offset + 36)
            valid_raw_end = min(len(data), raw_offset + raw_size) if raw_offset < len(data) else raw_offset
            blob = data[raw_offset:valid_raw_end] if raw_offset < valid_raw_end else b""
            sections.append({
                "index": index,
                "name": name,
                "virtual_address": _hex(image_base + virtual_address),
                "virtual_address_rva": _hex(virtual_address),
                "virtual_address_int": virtual_address,
                "virtual_size": virtual_size,
                "raw_offset": raw_offset,
                "raw_size": raw_size,
                "characteristics": _hex(characteristics),
                "characteristic_flags": _flags(characteristics, SECTION_CHARACTERISTICS),
                "entropy": _entropy(blob),
                "sha256": hashlib.sha256(blob).hexdigest() if blob else None,
                "raw_data_truncated": len(blob) != raw_size,
            })

        warnings: List[str] = []
        resource_rva, resource_size = directories[2] if len(directories) > 2 else (0, 0)
        resources, resource_warnings = _parse_resources(data, resource_rva, resource_size, sections, size_headers)
        warnings.extend(resource_warnings)
        tls_rva, tls_size = directories[9] if len(directories) > 9 else (0, 0)
        tls_callbacks: List[Dict[str, Any]] = []
        if tls_rva and tls_size:
            tls_callbacks, tls_warnings = _parse_tls_callbacks(
                data, tls_rva, is_pe_plus, image_base, sections, size_headers,
            )
            warnings.extend(tls_warnings)

        last_section_end = max([min(len(data), int(row["raw_offset"]) + int(row["raw_size"])) for row in sections] or [size_headers])
        overlay_blob = data[last_section_end:] if last_section_end < len(data) else b""
        overlay: Dict[str, Any] = {"present": bool(overlay_blob), "offset": last_section_end, "size": len(overlay_blob)}
        if overlay_blob:
            overlay.update(_blob_facts(overlay_blob))
        certificate_offset, certificate_size = directories[4] if len(directories) > 4 else (0, 0)
        certificate = {
            "present": bool(certificate_offset and certificate_size),
            "file_offset": certificate_offset,
            "size": certificate_size,
            "inside_overlay": bool(overlay_blob and last_section_end <= certificate_offset < len(data)),
        }

        public_sections = [{key: value for key, value in row.items() if key != "virtual_address_int"} for row in sections]
        result.update({
            "valid_pe": True,
            "format": "PE32+" if is_pe_plus else "PE32",
            "machine": _hex(machine),
            "architecture": MACHINES.get(machine, "machine_%04x" % machine),
            "coff_characteristics": _hex(coff_chars),
            "coff_characteristic_flags": _flags(coff_chars, COFF_CHARACTERISTICS),
            "compile_timestamp_epoch": timestamp,
            "compile_timestamp_utc": _timestamp(timestamp),
            "image_base": _hex(image_base),
            "entry_point_rva": _hex(entry_rva),
            "entry_point_va": _hex(image_base + entry_rva),
            "subsystem": SUBSYSTEMS.get(subsystem, "subsystem_%d" % subsystem),
            "subsystem_value": subsystem,
            "dll_characteristics": _hex(dll_chars),
            "dll_characteristic_flags": _flags(dll_chars, DLL_CHARACTERISTICS),
            "size_of_image": size_image,
            "size_of_headers": size_headers,
            "checksum": _hex(checksum),
            "sections": public_sections,
            "resources": resources,
            "tls_directory": {"present": bool(tls_rva and tls_size), "rva": _hex(tls_rva), "size": tls_size},
            "tls_callbacks": tls_callbacks,
            "overlay": overlay,
            "certificate_table": certificate,
            "warnings": sorted(set(warnings)),
        })
    except (OSError, PEFormatError, struct.error) as exc:
        result["warnings"] = [str(exc)]
    return result
