from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Literal, Sequence

from dllshim.errors import PeFormatError
from dllshim.models import MAX_PE_ORDINAL, ExportKind


@dataclass(frozen=True)
class SyntheticExport:
    ordinal: int
    name: str | None
    kind: ExportKind = ExportKind.CODE
    forward_target: str | None = None
    data_value: int = 0
    aliases: tuple[str, ...] = ()


def _ascii_bytes(value: str, label: str) -> bytes:
    try:
        return value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise PeFormatError(f"{label} must be ASCII for a PE export string: {value!r}") from exc


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def build_synthetic_dll(
    *,
    dll_name: str = "synthetic.dll",
    ordinal_base: int = 1,
    exports: Sequence[SyntheticExport] | None = None,
    arch: Literal["x64", "x86"] = "x64",
    image_base: int | None = None,
) -> bytes:
    """Build a deterministic, valid PE32+/PE32 DLL in pure stdlib Python."""
    if ordinal_base < 1 or ordinal_base > MAX_PE_ORDINAL:
        raise PeFormatError(f"ordinal_base must be in 1..{MAX_PE_ORDINAL}, got {ordinal_base}")
    if arch not in ("x64", "x86"):
        raise PeFormatError(f"Unsupported arch {arch!r}")

    if image_base is None:
        image_base = 0x180000000 if arch == "x64" else 0x10000000

    if exports is None:
        exports = [
            SyntheticExport(ordinal=ordinal_base, name="InitEngine", kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=ordinal_base + 1,
                name="?CreateEngine@sim@@YAPEAXH@Z",
                kind=ExportKind.CODE,
            ),
            SyntheticExport(ordinal=ordinal_base + 3, name=None, kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=ordinal_base + 4,
                name="g_EngineVersion",
                kind=ExportKind.DATA,
                data_value=0x00010004,
            ),
            SyntheticExport(
                ordinal=ordinal_base + 5,
                name="AllocHeapProxy",
                kind=ExportKind.FORWARDED,
                forward_target="NTDLL.RtlAllocHeap",
            ),
        ]

    seen_ordinals: set[int] = set()
    seen_names: set[str] = set()
    for sym in exports:
        if sym.ordinal < ordinal_base:
            raise PeFormatError(f"Export ordinal {sym.ordinal} < ordinal_base {ordinal_base}")
        if sym.ordinal > MAX_PE_ORDINAL:
            raise PeFormatError(
                f"Export ordinal {sym.ordinal} exceeds 16-bit PE maximum ({MAX_PE_ORDINAL})"
            )
        if sym.ordinal in seen_ordinals:
            raise PeFormatError(f"Duplicate export ordinal {sym.ordinal}")
        seen_ordinals.add(sym.ordinal)
        if sym.aliases and sym.name is None:
            raise PeFormatError("NONAME synthetic export cannot carry aliases")
        for export_name in ([sym.name] if sym.name is not None else []) + list(sym.aliases):
            if not export_name:
                raise PeFormatError("Export name must be non-empty or None")
            if export_name in seen_names:
                raise PeFormatError(f"Duplicate export name {export_name!r}")
            seen_names.add(export_name)
        if sym.kind == ExportKind.FORWARDED and (
            not sym.forward_target or not sym.forward_target.strip()
        ):
            raise PeFormatError(f"Forwarded export ordinal {sym.ordinal} requires a forward_target")

    file_align = 0x200
    sec_align = 0x1000
    headers_size = 0x400

    # Build .text section (16-byte padded `ret` stubs for CODE exports + entry point stub)
    text_buf = bytearray(
        b"\x33\xc0\x48\x83\xc0\x01\xc3" + b"\xcc" * 9
    )  # DllMain stub: mov eax,1; ret
    code_rva_offsets: dict[int, int] = {}
    for sym in exports:
        if sym.kind == ExportKind.CODE:
            code_rva_offsets[sym.ordinal] = len(text_buf)
            # xor eax, eax; ret; int3 padding to 16 bytes
            text_buf.extend(b"\x48\x31\xc0\xc3" + b"\xcc" * 12)

    text_vsize = max(len(text_buf), 16)
    text_rva = 0x1000
    text_raw = bytes(text_buf).ljust(_align_up(len(text_buf), file_align), b"\x00")

    # Compute .rdata RVA (must hold IMAGE_EXPORT_DIRECTORY and tables)
    rdata_rva = text_rva + _align_up(text_vsize, sec_align)

    # Pre-size .data section after .rdata; we first build .rdata with placeholder data RVAs?
    # Better: compute .rdata size first, or put .data AFTER .text and BEFORE .rdata?
    # Putting .data at known RVA: let's calculate exact .rdata size first!
    num_funcs = max((sym.ordinal - ordinal_base + 1 for sym in exports), default=0)
    # (name, ordinal) for every name-table entry, aliases included, sorted
    # by name bytes as the PE spec requires for AddressOfNames.
    named_exports = sorted(
        (
            (export_name, sym.ordinal)
            for sym in exports
            if sym.name is not None
            for export_name in [sym.name, *sym.aliases]
        ),
        key=lambda item: _ascii_bytes(item[0], "export name"),
    )
    num_names = len(named_exports)

    exp_dir_struct_size = 40
    funcs_table_size = 4 * num_funcs
    names_table_size = 4 * num_names
    ords_table_size = 2 * num_names

    strings_buf = bytearray()
    dll_name_rel = len(strings_buf)
    strings_buf.extend(_ascii_bytes(dll_name, "dll_name") + b"\x00")

    name_rel_offsets: dict[str, int] = {}
    for export_name, _ordinal in named_exports:
        name_rel_offsets[export_name] = len(strings_buf)
        strings_buf.extend(_ascii_bytes(export_name, "export name") + b"\x00")

    fwd_rel_offsets: dict[int, int] = {}
    for sym in exports:
        if sym.kind == ExportKind.FORWARDED:
            assert sym.forward_target is not None
            fwd_rel_offsets[sym.ordinal] = len(strings_buf)
            strings_buf.extend(_ascii_bytes(sym.forward_target, "forward_target") + b"\x00")

    tables_base = exp_dir_struct_size
    funcs_table_off = tables_base
    names_table_off = funcs_table_off + funcs_table_size
    ords_table_off = names_table_off + names_table_size
    strings_off = ords_table_off + ords_table_size

    rdata_total_size = strings_off + len(strings_buf)
    rdata_vsize = max(rdata_total_size, 16)
    data_rva = rdata_rva + _align_up(rdata_vsize, sec_align)

    # Build .data section
    data_buf = bytearray()
    data_rva_offsets: dict[int, int] = {}
    for sym in exports:
        if sym.kind == ExportKind.DATA:
            data_rva_offsets[sym.ordinal] = len(data_buf)
            data_buf.extend(struct.pack("<Q", sym.data_value & 0xFFFFFFFFFFFFFFFF))
    if not data_buf:
        data_buf.extend(b"\x00" * 16)
    data_vsize = len(data_buf)
    data_raw = bytes(data_buf).ljust(_align_up(len(data_buf), file_align), b"\x00")

    # Assemble .rdata section
    rdata_buf = bytearray(rdata_total_size)
    struct.pack_into(
        "<IIHHIIIIIII",
        rdata_buf,
        0,
        0,  # Characteristics
        0x69700000,  # TimeDateStamp
        0,  # MajorVersion
        0,  # MinorVersion
        rdata_rva + strings_off + dll_name_rel,  # Name RVA
        ordinal_base,
        num_funcs,
        num_names,
        rdata_rva + funcs_table_off,
        rdata_rva + names_table_off if num_names > 0 else 0,
        rdata_rva + ords_table_off if num_names > 0 else 0,
    )

    for sym in exports:
        func_idx = sym.ordinal - ordinal_base
        if sym.kind == ExportKind.CODE:
            fn_rva = text_rva + code_rva_offsets[sym.ordinal]
        elif sym.kind == ExportKind.DATA:
            fn_rva = data_rva + data_rva_offsets[sym.ordinal]
        else:
            fn_rva = rdata_rva + strings_off + fwd_rel_offsets[sym.ordinal]
        struct.pack_into("<I", rdata_buf, funcs_table_off + func_idx * 4, fn_rva)

    for i, (export_name, export_ordinal) in enumerate(named_exports):
        func_idx = export_ordinal - ordinal_base
        struct.pack_into(
            "<I",
            rdata_buf,
            names_table_off + i * 4,
            rdata_rva + strings_off + name_rel_offsets[export_name],
        )
        struct.pack_into("<H", rdata_buf, ords_table_off + i * 2, func_idx)

    rdata_buf[strings_off : strings_off + len(strings_buf)] = strings_buf
    rdata_raw = bytes(rdata_buf).ljust(_align_up(len(rdata_buf), file_align), b"\x00")

    # File offsets for sections
    text_file_off = headers_size
    rdata_file_off = text_file_off + len(text_raw)
    data_file_off = rdata_file_off + len(rdata_raw)
    size_of_image = data_rva + _align_up(data_vsize, sec_align)

    # Assemble headers
    hdr = bytearray(headers_size)
    hdr[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", hdr, 0x3C, e_lfanew)
    hdr[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"

    coff_off = e_lfanew + 4
    machine = 0x8664 if arch == "x64" else 0x014C
    opt_size = 240 if arch == "x64" else 224
    coff_chars = 0x2022 if arch == "x64" else 0x2102
    struct.pack_into("<HHIIIHH", hdr, coff_off, machine, 3, 0x69700000, 0, 0, opt_size, coff_chars)

    opt_off = coff_off + 20
    if arch == "x64":
        struct.pack_into(
            "<HBBIIIII",
            hdr,
            opt_off,
            0x020B,  # Magic PE32+
            14,
            0,
            len(text_raw),
            len(rdata_raw) + len(data_raw),
            0,
            text_rva,
            text_rva,
        )
        struct.pack_into(
            "<QIIHHHHHHIIIIHHQQQQII",
            hdr,
            opt_off + 24,
            image_base,
            sec_align,
            file_align,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            headers_size,
            0,
            3,  # IMAGE_SUBSYSTEM_WINDOWS_CUI
            0x0160,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        dd_off = opt_off + 112
    else:
        struct.pack_into(
            "<HBBIIIIII",
            hdr,
            opt_off,
            0x010B,  # Magic PE32
            14,
            0,
            len(text_raw),
            len(rdata_raw) + len(data_raw),
            0,
            text_rva,
            text_rva,
            rdata_rva,
        )
        struct.pack_into(
            "<IIIHHHHHHIIIIHHIIIIII",
            hdr,
            opt_off + 28,
            image_base & 0xFFFFFFFF,
            sec_align,
            file_align,
            6,
            0,
            0,
            0,
            6,
            0,
            0,
            size_of_image,
            headers_size,
            0,
            3,
            0x0140,
            0x100000,
            0x1000,
            0x100000,
            0x1000,
            0,
            16,
        )
        dd_off = opt_off + 96

    # Export Data Directory #0
    struct.pack_into("<II", hdr, dd_off, rdata_rva, rdata_total_size)

    # Section Headers
    sec_off = opt_off + opt_size
    section_defs = [
        (b".text", text_vsize, text_rva, len(text_raw), text_file_off, 0x60000020),
        (b".rdata", rdata_vsize, rdata_rva, len(rdata_raw), rdata_file_off, 0x40000040),
        (b".data", data_vsize, data_rva, len(data_raw), data_file_off, 0xC0000040),
    ]
    for i, (sname, vsize, vrva, rsize, roff, schars) in enumerate(section_defs):
        off = sec_off + i * 40
        hdr[off : off + 8] = sname.ljust(8, b"\x00")
        struct.pack_into("<IIIIIIHHI", hdr, off + 8, vsize, vrva, rsize, roff, 0, 0, 0, 0, schars)

    return bytes(hdr) + text_raw + rdata_raw + data_raw
