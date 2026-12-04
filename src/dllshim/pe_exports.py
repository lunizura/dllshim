from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dllshim.errors import PeFormatError
from dllshim.models import (
    MAX_PE_ORDINAL,
    MAX_PE_STRING_LEN,
    ExportKind,
    ExportSymbol,
    ProxyConfig,
    ShimSpec,
    extract_pe_basename,
)

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_I386 = 0x014C
PE32_MAGIC = 0x010B
PE32_PLUS_MAGIC = 0x020B
IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
EXEC_SECTION_MASK = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE

WELL_KNOWN_SYSTEM32_DLLS: frozenset[str] = frozenset(
    {
        "version.dll",
        "winhttp.dll",
        "winmm.dll",
        "dxgi.dll",
        "d3d11.dll",
        "dinput8.dll",
        "dwmapi.dll",
        "uxtheme.dll",
        "dbghelp.dll",
        "hid.dll",
        "iphlpapi.dll",
        "ws2_32.dll",
    }
)


@dataclass(frozen=True)
class _SectionHeader:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int

    @property
    def is_exec(self) -> bool:
        return bool(self.characteristics & EXEC_SECTION_MASK)

    @property
    def mapped_span(self) -> int:
        return max(self.virtual_size, self.raw_size)


def demangle_hint(name: str | None) -> str | None:
    """Return a lightweight human-readable C++ MSVC demangle hint, or None."""
    if not name or not name.startswith("?"):
        return None
    body = name[1:]
    if "@@" not in body:
        return None
    qual_part = body.split("@@", 1)[0]
    if qual_part.startswith("?0"):
        parts = [p for p in qual_part[2:].split("@") if p]
        if not parts:
            return None
        cls = parts[0]
        ns = "::".join(reversed(parts))
        return f"{ns}::{cls}(...)"
    if qual_part.startswith("?1"):
        parts = [p for p in qual_part[2:].split("@") if p]
        if not parts:
            return None
        cls = parts[0]
        ns = "::".join(reversed(parts))
        return f"{ns}::~{cls}()"
    if qual_part.startswith("?"):
        return None
    parts = [p for p in qual_part.split("@") if p]
    if not parts:
        return None
    if len(parts) == 1:
        return f"{parts[0]}(...)"
    func = parts[0]
    scopes = "::".join(reversed(parts[1:]))
    return f"{scopes}::{func}(...)"


def default_upstream_target(dll_name: str) -> str:
    clean_name = extract_pe_basename(dll_name) or dll_name.strip()
    if clean_name.lower() in WELL_KNOWN_SYSTEM32_DLLS:
        return f"\\\\.\\GLOBALROOT\\SystemRoot\\System32\\{clean_name}"
    if clean_name.lower().endswith(".dll"):
        stem = clean_name[:-4]
    else:
        stem = Path(clean_name).stem
    stem = stem.strip(".") or "target"
    return f"{stem}_orig.dll"


def parse_pe_exports_file(path: str | Path) -> ShimSpec:
    p = Path(path)
    data = p.read_bytes()
    return parse_pe_exports(data, dll_name_hint=p.name)


def parse_pe_exports(data: bytes, *, dll_name_hint: str = "target.dll") -> ShimSpec:
    if len(data) < 64 or data[:2] != b"MZ":
        raise PeFormatError("Not a valid PE binary: missing MZ DOS header")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data):
        raise PeFormatError("Truncated PE header: e_lfanew out of bounds")
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise PeFormatError("Not a valid PE binary: missing PE\\0\\0 signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )

    arch: Literal["x64", "x86"]
    if machine == IMAGE_FILE_MACHINE_AMD64:
        arch = "x64"
    elif machine == IMAGE_FILE_MACHINE_I386:
        arch = "x86"
    else:
        raise PeFormatError(f"Unsupported COFF machine type: 0x{machine:04X}")

    opt_off = coff_off + 20
    if opt_size < 2 or opt_off + opt_size > len(data):
        raise PeFormatError("Truncated or invalid Optional Header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == PE32_PLUS_MAGIC:
        if machine != IMAGE_FILE_MACHINE_AMD64:
            raise PeFormatError(
                f"COFF machine 0x{machine:04X} mismatches PE32+ Optional Header magic 0x{magic:04X}"
            )
        if opt_size < 120:
            raise PeFormatError("PE32+ Optional Header too small for Data Directories")
        image_base = struct.unpack_from("<Q", data, opt_off + 24)[0]
        num_dd = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    elif magic == PE32_MAGIC:
        if machine != IMAGE_FILE_MACHINE_I386:
            raise PeFormatError(
                f"COFF machine 0x{machine:04X} mismatches PE32 Optional Header magic 0x{magic:04X}"
            )
        if opt_size < 104:
            raise PeFormatError("PE32 Optional Header too small for Data Directories")
        image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
        num_dd = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    else:
        raise PeFormatError(f"Unsupported Optional Header magic: 0x{magic:04X}")

    # SizeOfImage sits at offset 56 in both PE32 and PE32+ optional headers.
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]

    sec_table_off = opt_off + opt_size
    if sec_table_off + num_sections * 40 > len(data):
        raise PeFormatError("Truncated section header table")

    sections: list[_SectionHeader] = []
    for idx in range(num_sections):
        s_off = sec_table_off + idx * 40
        raw_name = data[s_off : s_off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vrva, rsize, roff = struct.unpack_from("<IIII", data, s_off + 8)
        chars = struct.unpack_from("<I", data, s_off + 36)[0]
        sections.append(
            _SectionHeader(
                name=raw_name,
                virtual_size=vsize,
                virtual_address=vrva,
                raw_size=rsize,
                raw_offset=roff,
                characteristics=chars,
            )
        )

    def find_section(rva: int) -> _SectionHeader | None:
        for sec in sections:
            span = sec.mapped_span
            if span > 0 and sec.virtual_address <= rva < sec.virtual_address + span:
                return sec
        return None

    def rva_to_offset_and_limit(rva: int) -> tuple[int, int] | None:
        sec = find_section(rva)
        if sec is None:
            headers_end = min(opt_off + opt_size, len(data))
            if 0 <= rva < headers_end:
                return (rva, headers_end)
            return None
        delta = rva - sec.virtual_address
        if delta < 0 or delta >= sec.raw_size:
            return None
        file_off = sec.raw_offset + delta
        sec_end = sec.raw_offset + sec.raw_size
        if file_off >= len(data) or file_off >= sec_end:
            return None
        return (file_off, min(sec_end, len(data)))

    def read_cstr_rva(rva: int, *, required: bool = False, label: str = "string") -> str:
        if rva == 0:
            if required:
                raise PeFormatError(f"Null RVA for {label}")
            return ""
        span = rva_to_offset_and_limit(rva)
        if span is None:
            raise PeFormatError(f"Out-of-bounds RVA 0x{rva:X} for {label}")
        off, limit = span
        # Cap the scan: a hostile section must not make us materialise (and
        # later print/emit) a multi-megabyte "export name".
        scan_limit = min(limit, off + MAX_PE_STRING_LEN + 1)
        end = data.find(b"\x00", off, scan_limit)
        if end == -1:
            if scan_limit < limit:
                raise PeFormatError(
                    f"{label} at RVA 0x{rva:X} exceeds maximum PE string length "
                    f"({MAX_PE_STRING_LEN} bytes)"
                )
            raise PeFormatError(f"Unterminated {label} at RVA 0x{rva:X} exceeds section raw bounds")
        return data[off:end].decode("ascii", errors="replace")

    if num_dd < 1 or dd_off + 8 > opt_off + opt_size:
        raise PeFormatError("PE image has no Export Directory")

    exp_dir_rva, exp_dir_size = struct.unpack_from("<II", data, dd_off)
    if exp_dir_rva == 0 or exp_dir_size < 40:
        raise PeFormatError("PE image has no Export Directory")
    # The [rva, rva+size) range decides forwarder classification, so an
    # absurd size must not wrap the 32-bit RVA space or extend past the
    # mapped image and swallow DATA/code RVAs into fake forwarders.
    if exp_dir_rva + exp_dir_size > 0x1_0000_0000:
        raise PeFormatError(
            f"Export Directory range RVA 0x{exp_dir_rva:X} + size 0x{exp_dir_size:X} "
            f"overflows the 32-bit RVA space"
        )
    if size_of_image and exp_dir_rva + exp_dir_size > size_of_image:
        raise PeFormatError(
            f"Export Directory range RVA 0x{exp_dir_rva:X} + size 0x{exp_dir_size:X} "
            f"exceeds SizeOfImage 0x{size_of_image:X}"
        )

    exp_span = rva_to_offset_and_limit(exp_dir_rva)
    if exp_span is None or exp_span[0] + 40 > exp_span[1]:
        raise PeFormatError("Invalid or truncated Export Directory RVA")
    exp_off = exp_span[0]

    (
        _exp_chars,
        _ts,
        _maj,
        _min,
        name_rva,
        ordinal_base,
        num_funcs,
        num_names,
        addr_funcs_rva,
        addr_names_rva,
        addr_ords_rva,
    ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)

    if ordinal_base < 1 or ordinal_base > MAX_PE_ORDINAL:
        raise PeFormatError(
            f"Invalid Export Directory OrdinalBase {ordinal_base}; expected 1..{MAX_PE_ORDINAL}"
        )

    internal_name = read_cstr_rva(name_rva, required=False, label="Export Directory Name")
    dll_name = extract_pe_basename(internal_name) if internal_name else ""
    if not dll_name:
        dll_name = extract_pe_basename(dll_name_hint)
    if not dll_name:
        raise PeFormatError("Unable to determine a non-empty DLL name from PE or filename hint")

    funcs_off: int | None = None
    if num_funcs > 0:
        funcs_span = rva_to_offset_and_limit(addr_funcs_rva)
        if funcs_span is None or funcs_span[0] + num_funcs * 4 > funcs_span[1]:
            raise PeFormatError("Export AddressOfFunctions table is out of bounds")
        funcs_off = funcs_span[0]

    idx_to_names: dict[int, list[str]] = {}
    seen_export_names: set[str] = set()
    if num_names > 0:
        names_span = rva_to_offset_and_limit(addr_names_rva)
        ords_span = rva_to_offset_and_limit(addr_ords_rva)
        if names_span is None or names_span[0] + num_names * 4 > names_span[1]:
            raise PeFormatError("Export AddressOfNames table is out of bounds")
        if ords_span is None or ords_span[0] + num_names * 2 > ords_span[1]:
            raise PeFormatError("Export AddressOfNameOrdinals table is out of bounds")
        names_off = names_span[0]
        ords_off = ords_span[0]
        name_rvas = struct.unpack_from(f"<{num_names}I", data, names_off)
        name_ords = struct.unpack_from(f"<{num_names}H", data, ords_off)

        for i in range(num_names):
            fn_name_rva = name_rvas[i]
            func_idx = name_ords[i]
            if func_idx >= num_funcs:
                raise PeFormatError(
                    f"AddressOfNameOrdinals entry {i} points to invalid function index {func_idx}"
                )
            if ordinal_base + func_idx > MAX_PE_ORDINAL:
                raise PeFormatError(
                    f"Export ordinal {ordinal_base + func_idx} exceeds 16-bit PE maximum "
                    f"({MAX_PE_ORDINAL})"
                )
            fn_name = read_cstr_rva(fn_name_rva, required=True, label=f"Export name[{i}]")
            if not fn_name:
                raise PeFormatError(f"Export name entry {i} is empty")
            if fn_name in seen_export_names:
                raise PeFormatError(f"Duplicate export name {fn_name!r} in PE Export Directory")
            seen_export_names.add(fn_name)
            # Several names may point at one EAT slot (aliases); keep all
            # of them instead of silently dropping every name after the first.
            idx_to_names.setdefault(func_idx, []).append(fn_name)

    exports: list[ExportSymbol] = []
    if funcs_off is not None:
        exp_end_rva = exp_dir_rva + exp_dir_size
        func_rvas = struct.unpack_from(f"<{num_funcs}I", data, funcs_off)
        for func_idx in range(num_funcs):
            fn_rva = func_rvas[func_idx]
            if fn_rva == 0:
                if func_idx in idx_to_names:
                    # A name pointing at an empty EAT slot would silently
                    # vanish from the shim; refuse instead of dropping it.
                    raise PeFormatError(
                        f"Named export {idx_to_names[func_idx][0]!r} (ordinal "
                        f"{ordinal_base + func_idx}) points at a null "
                        f"AddressOfFunctions entry"
                    )
                continue

            ordinal = ordinal_base + func_idx
            if ordinal > MAX_PE_ORDINAL:
                raise PeFormatError(
                    f"Export ordinal {ordinal} exceeds 16-bit PE maximum ({MAX_PE_ORDINAL})"
                )

            names_for_slot = idx_to_names.get(func_idx, [])
            name = names_for_slot[0] if names_for_slot else None
            aliases = names_for_slot[1:]
            sec = find_section(fn_rva)
            section_name = sec.name if sec is not None else ""

            if exp_dir_rva <= fn_rva < exp_end_rva:
                forward_target = read_cstr_rva(
                    fn_rva,
                    required=True,
                    label=f"Forward target (ordinal {ordinal})",
                )
                if not forward_target:
                    raise PeFormatError(
                        f"Forwarded export ordinal {ordinal} has empty forward target string"
                    )
                exports.append(
                    ExportSymbol(
                        ordinal=ordinal,
                        name=name,
                        rva=fn_rva,
                        kind=ExportKind.FORWARDED,
                        forward_target=forward_target,
                        section_name=section_name,
                        trace_enabled=False,
                        aliases=aliases,
                    )
                )
            else:
                kind = ExportKind.CODE if (sec is not None and sec.is_exec) else ExportKind.DATA
                exports.append(
                    ExportSymbol(
                        ordinal=ordinal,
                        name=name,
                        rva=fn_rva,
                        kind=kind,
                        forward_target=None,
                        section_name=section_name,
                        trace_enabled=False,
                        aliases=aliases,
                    )
                )

    return ShimSpec(
        dll_name=dll_name,
        arch=arch,
        ordinal_base=ordinal_base,
        image_base=image_base,
        config=ProxyConfig(
            mode="forward",
            upstream_target=default_upstream_target(dll_name),
        ),
        exports=exports,
    )
