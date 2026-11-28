from __future__ import annotations

import struct

import pytest

from dllshim.codegen_cpp import generate_shim_project
from dllshim.errors import PeFormatError, ShimValidationError
from dllshim.models import (
    ExportKind,
    ExportSymbol,
    ProxyConfig,
    ShimSpec,
    validate_shim_spec,
)
from dllshim.oracle import _is_self_forwarding_loop, verify_shim_spec
from dllshim.pe_exports import demangle_hint, parse_pe_exports
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll


def test_parse_synthetic_pe32_plus_all_edge_cases() -> None:
    dll_bytes = build_synthetic_dll(
        dll_name="engine_api.dll",
        ordinal_base=10,
        exports=[
            SyntheticExport(ordinal=10, name="InitEngine", kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=12,
                name="?CreateEngine@sim@@YAPEAXH@Z",
                kind=ExportKind.CODE,
            ),
            SyntheticExport(ordinal=15, name=None, kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=17,
                name="g_EngineFlags",
                kind=ExportKind.DATA,
                data_value=0xCAFEBABE,
            ),
            SyntheticExport(
                ordinal=19,
                name="AllocHeapProxy",
                kind=ExportKind.FORWARDED,
                forward_target="NTDLL.RtlAllocHeap",
            ),
        ],
    )

    spec = parse_pe_exports(dll_bytes)
    assert spec.dll_name == "engine_api.dll"
    assert spec.arch == "x64"
    assert spec.ordinal_base == 10
    assert spec.image_base == 0x180000000
    assert spec.config.upstream_target == "engine_api_orig.dll"

    # Sparse ordinal gaps (11, 13, 14, 16, 18) must be skipped
    by_ord = {sym.ordinal: sym for sym in spec.exports}
    assert list(by_ord.keys()) == [10, 12, 15, 17, 19]

    assert by_ord[10].name == "InitEngine"
    assert by_ord[10].kind == ExportKind.CODE
    assert by_ord[10].section_name == ".text"

    assert by_ord[12].name == "?CreateEngine@sim@@YAPEAXH@Z"
    assert by_ord[12].kind == ExportKind.CODE
    assert demangle_hint(by_ord[12].name) == "sim::CreateEngine(...)"

    assert by_ord[15].name is None
    assert by_ord[15].kind == ExportKind.CODE

    assert by_ord[17].name == "g_EngineFlags"
    assert by_ord[17].kind == ExportKind.DATA
    assert by_ord[17].section_name == ".data"

    assert by_ord[19].name == "AllocHeapProxy"
    assert by_ord[19].kind == ExportKind.FORWARDED
    assert by_ord[19].forward_target == "NTDLL.RtlAllocHeap"


def test_parse_system32_dll_default_globalroot_and_ordinal_base_1() -> None:
    dll_bytes = build_synthetic_dll(
        dll_name="version.dll",
        ordinal_base=1,
        exports=[
            SyntheticExport(ordinal=1, name="GetFileVersionInfoW", kind=ExportKind.CODE),
            SyntheticExport(ordinal=2, name="VerQueryValueW", kind=ExportKind.CODE),
        ],
    )
    spec = parse_pe_exports(dll_bytes)
    assert spec.ordinal_base == 1
    assert spec.config.upstream_target == "\\\\.\\GLOBALROOT\\SystemRoot\\System32\\version.dll"


def test_parse_pe32_x86_image() -> None:
    dll_bytes = build_synthetic_dll(
        dll_name="legacy32.dll",
        ordinal_base=5,
        arch="x86",
        exports=[
            SyntheticExport(ordinal=5, name="LegacyInit", kind=ExportKind.CODE),
            SyntheticExport(ordinal=7, name=None, kind=ExportKind.DATA, data_value=42),
        ],
    )
    spec = parse_pe_exports(dll_bytes)
    assert spec.arch == "x86"
    assert spec.image_base == 0x10000000
    assert [(s.ordinal, s.name, s.kind) for s in spec.exports] == [
        (5, "LegacyInit", ExportKind.CODE),
        (7, None, ExportKind.DATA),
    ]


def test_parse_corrupt_pe_rejections() -> None:
    with pytest.raises(PeFormatError):
        parse_pe_exports(b"not a pe file")

    with pytest.raises(PeFormatError):
        parse_pe_exports(b"MZ" + b"\x00" * 62)

    valid = bytearray(build_synthetic_dll())
    # Corrupt PE signature
    e_lfanew = struct.unpack_from("<I", valid, 0x3C)[0]
    corrupt_sig = bytearray(valid)
    corrupt_sig[e_lfanew : e_lfanew + 4] = b"XX\x00\x00"
    with pytest.raises(PeFormatError):
        parse_pe_exports(bytes(corrupt_sig))

    # Clear Export Data Directory RVA & Size
    no_exp = bytearray(valid)
    dd0_off = e_lfanew + 4 + 20 + 112
    struct.pack_into("<II", no_exp, dd0_off, 0, 0)
    with pytest.raises(PeFormatError):
        parse_pe_exports(bytes(no_exp))


def test_parse_pe_edge_case_hardening() -> None:
    # 1. COFF machine vs Optional Header magic mismatch (I386 + PE32+, AMD64 + PE32)
    pe64 = bytearray(build_synthetic_dll(dll_name="mismatch64.dll", arch="x64"))
    e_lfanew = struct.unpack_from("<I", pe64, 0x3C)[0]
    struct.pack_into("<H", pe64, e_lfanew + 4, 0x014C)  # I386 machine with PE32+ magic
    with pytest.raises(PeFormatError, match="mismatches"):
        parse_pe_exports(bytes(pe64))

    pe32 = bytearray(build_synthetic_dll(dll_name="mismatch32.dll", arch="x86"))
    e_lfanew_32 = struct.unpack_from("<I", pe32, 0x3C)[0]
    struct.pack_into("<H", pe32, e_lfanew_32 + 4, 0x8664)  # AMD64 machine with PE32 magic
    with pytest.raises(PeFormatError, match="mismatches"):
        parse_pe_exports(bytes(pe32))

    # 2. Section raw_offset + raw_size end bounds enforced on EAT & strings
    sec_trunc = bytearray(
        build_synthetic_dll(
            dll_name="sec_trunc.dll",
            ordinal_base=1,
            exports=[
                SyntheticExport(ordinal=1, name=None, kind=ExportKind.CODE),
                SyntheticExport(ordinal=2, name=None, kind=ExportKind.CODE),
            ],
        )
    )
    e_lf = struct.unpack_from("<I", sec_trunc, 0x3C)[0]
    sec1_off = e_lf + 24 + 240 + 40  # .rdata section header
    rdata_trunc_off = struct.unpack_from("<I", sec_trunc, sec1_off + 20)[0]
    # IMAGE_EXPORT_DIRECTORY is [0..40), 2-entry EAT is [40..48); truncate raw_size to 42
    struct.pack_into("<I", sec_trunc, sec1_off + 16, 42)
    with pytest.raises(PeFormatError, match="Out-of-bounds RVA"):
        parse_pe_exports(bytes(sec_trunc))
    # Clear Name RVA so parser proceeds to EAT and enforces EAT section end bounds
    struct.pack_into("<I", sec_trunc, rdata_trunc_off + 12, 0)
    with pytest.raises(PeFormatError, match="AddressOfFunctions"):
        parse_pe_exports(bytes(sec_trunc))

    # Truncate .rdata raw_size inside a NUL-terminated export name string
    str_trunc = bytearray(
        build_synthetic_dll(
            dll_name="str_trunc.dll",
            ordinal_base=1,
            exports=[SyntheticExport(ordinal=1, name="LongExportName", kind=ExportKind.CODE)],
        )
    )
    e_lf_s = struct.unpack_from("<I", str_trunc, 0x3C)[0]
    sec1_s = e_lf_s + 24 + 240 + 40
    # 40 hdr + 4 EAT + 4 ENPT + 2 EOT = 50, then "str_trunc.dll\0" (14 bytes -> 64),
    # then "LongExportName\0" (15 bytes -> 79). Truncate raw_size to 70 so NUL is past raw_size.
    struct.pack_into("<I", str_trunc, sec1_s + 16, 70)
    with pytest.raises(PeFormatError, match="Unterminated"):
        parse_pe_exports(bytes(str_trunc))

    # 3. OrdinalBase == 0 must raise PeFormatError (no silent shift to 1)
    base0 = bytearray(
        build_synthetic_dll(
            dll_name="base0.dll",
            ordinal_base=1,
            exports=[SyntheticExport(ordinal=1, name="Slot0", kind=ExportKind.CODE)],
        )
    )
    e_lf_b = struct.unpack_from("<I", base0, 0x3C)[0]
    sec1_b = e_lf_b + 24 + 240 + 40
    rdata_file_off = struct.unpack_from("<I", base0, sec1_b + 20)[0]
    struct.pack_into("<I", base0, rdata_file_off + 16, 0)
    with pytest.raises(PeFormatError, match="OrdinalBase"):
        parse_pe_exports(bytes(base0))

    # 4. Ordinal > 65535 (both OrdinalBase > 65535 and OrdinalBase + func_idx > 65535)
    high_base = bytearray(base0)
    struct.pack_into("<I", high_base, rdata_file_off + 16, 70000)
    with pytest.raises(PeFormatError, match="OrdinalBase"):
        parse_pe_exports(bytes(high_base))

    overflow_ord = bytearray(
        build_synthetic_dll(
            dll_name="ovf.dll",
            ordinal_base=1,
            exports=[
                SyntheticExport(ordinal=1, name="A", kind=ExportKind.CODE),
                SyntheticExport(ordinal=2, name="B", kind=ExportKind.CODE),
            ],
        )
    )
    e_lf_o = struct.unpack_from("<I", overflow_ord, 0x3C)[0]
    rdata_o = struct.unpack_from("<I", overflow_ord, e_lf_o + 24 + 240 + 40 + 20)[0]
    struct.pack_into("<I", overflow_ord, rdata_o + 16, 65535)  # idx 1 -> 65536 > 65535
    with pytest.raises(PeFormatError, match="16-bit PE maximum"):
        parse_pe_exports(bytes(overflow_ord))

    # 5. Cross-platform internal_name basename extraction & degenerate "\\" fallback
    win_path_pe = build_synthetic_dll(
        dll_name=r"C:\Windows\System32\version.dll",
        ordinal_base=1,
        exports=[SyntheticExport(ordinal=1, name="VerQueryValueW", kind=ExportKind.CODE)],
    )
    parsed_win = parse_pe_exports(win_path_pe)
    assert parsed_win.dll_name == "version.dll"
    assert (
        parsed_win.config.upstream_target == "\\\\.\\GLOBALROOT\\SystemRoot\\System32\\version.dll"
    )

    slash_pe = build_synthetic_dll(
        dll_name="\\",
        ordinal_base=1,
        exports=[SyntheticExport(ordinal=1, name="Foo", kind=ExportKind.CODE)],
    )
    parsed_fallback = parse_pe_exports(slash_pe, dll_name_hint="fallback.dll")
    assert parsed_fallback.dll_name == "fallback.dll"
    with pytest.raises(PeFormatError, match="non-empty DLL name"):
        parse_pe_exports(slash_pe, dll_name_hint="")

    # 6. Duplicate export names in malformed PE must raise PeFormatError
    dup_pe = bytearray(
        build_synthetic_dll(
            dll_name="dup.dll",
            ordinal_base=1,
            exports=[
                SyntheticExport(ordinal=1, name="AAA", kind=ExportKind.CODE),
                SyntheticExport(ordinal=2, name="BBB", kind=ExportKind.CODE),
            ],
        )
    )
    pos = dup_pe.find(b"BBB\x00")
    assert pos != -1
    dup_pe[pos : pos + 3] = b"AAA"
    with pytest.raises(PeFormatError, match="Duplicate export name"):
        parse_pe_exports(bytes(dup_pe))


def test_shim_spec_json_roundtrip_and_strict_validation() -> None:
    spec = parse_pe_exports(build_synthetic_dll())
    roundtrip = ShimSpec.from_json(spec.to_json())
    assert roundtrip == spec

    # Boundary ordinal 65535 is valid
    max_ord_spec = ShimSpec(
        dll_name="maxord.dll",
        arch="x64",
        ordinal_base=65535,
        image_base=0x180000000,
        config=ProxyConfig(mode="trace", upstream_target="maxord_orig.dll"),
        exports=[ExportSymbol(ordinal=65535, name="TopOrd", rva=0x1000, kind=ExportKind.CODE)],
    )
    validate_shim_spec(max_ord_spec)
    assert verify_shim_spec(max_ord_spec).passed is True

    # Ordinal > 65535 must fail validation and Oracle
    too_high_spec = ShimSpec(
        dll_name="highord.dll",
        arch="x64",
        ordinal_base=1,
        image_base=0x180000000,
        config=ProxyConfig(mode="trace", upstream_target="highord_orig.dll"),
        exports=[ExportSymbol(ordinal=70000, name="BadOrd", rva=0x1000, kind=ExportKind.CODE)],
    )
    with pytest.raises(ShimValidationError, match="65535"):
        validate_shim_spec(too_high_spec)
    assert verify_shim_spec(too_high_spec).passed is False

    bad_trace_data = ShimSpec(
        dll_name="bad.dll",
        arch="x64",
        ordinal_base=1,
        image_base=0x180000000,
        config=ProxyConfig(mode="trace", upstream_target="bad_orig.dll"),
        exports=[
            ExportSymbol(
                ordinal=1,
                name="g_Var",
                rva=0x3000,
                kind=ExportKind.DATA,
                trace_enabled=True,
            )
        ],
    )
    with pytest.raises(ShimValidationError):
        validate_shim_spec(bad_trace_data)

    # Strict JSON deserialization: reject string "false" for bool and bool for int
    with pytest.raises(ShimValidationError, match="boolean"):
        ExportSymbol.from_dict(
            {"ordinal": 1, "name": "Foo", "rva": 0x1000, "kind": "code", "trace_enabled": "false"}
        )
    with pytest.raises(ShimValidationError, match="integer"):
        ExportSymbol.from_dict(
            {"ordinal": True, "name": "Foo", "rva": 0x1000, "kind": "code", "trace_enabled": False}
        )
    with pytest.raises(ShimValidationError, match="integer"):
        ExportSymbol.from_dict(
            {"ordinal": 1, "name": "Foo", "rva": False, "kind": "code", "trace_enabled": False}
        )
    with pytest.raises(ShimValidationError, match="integer"):
        ShimSpec.from_dict(
            {
                "dll_name": "ok.dll",
                "arch": "x64",
                "ordinal_base": True,
                "image_base": 0x180000000,
                "config": {"mode": "forward", "upstream_target": "ok_orig.dll"},
                "exports": [],
            }
        )


def test_oracle_passes_valid_system32_and_custom_trace_specs() -> None:
    version_dll = build_synthetic_dll(
        dll_name="version.dll",
        ordinal_base=1,
        exports=[
            SyntheticExport(ordinal=1, name="GetFileVersionInfoW", kind=ExportKind.CODE),
            SyntheticExport(ordinal=2, name="VerQueryValueW", kind=ExportKind.CODE),
            SyntheticExport(ordinal=4, name=None, kind=ExportKind.CODE),
            SyntheticExport(ordinal=5, name="g_VersionFlags", kind=ExportKind.DATA, data_value=7),
            SyntheticExport(
                ordinal=6,
                name="MemAlloc",
                kind=ExportKind.FORWARDED,
                forward_target="NTDLL.RtlAllocHeap",
            ),
        ],
    )
    spec = parse_pe_exports(version_dll)
    spec.config.mode = "trace"
    result = verify_shim_spec(spec)
    assert result.passed is True
    assert result.score == 100.0
    assert result.gate1.passed is True
    assert result.gate2.passed is True
    assert result.gate3.passed is True


def test_oracle_rejects_self_forwarding_loader_loop_variants() -> None:
    # Direct unit checks for _is_self_forwarding_loop
    assert _is_self_forwarding_loop("version.dll", "version.dll") is True
    assert _is_self_forwarding_loop("version.dll", "VERSION.DLL") is True
    assert _is_self_forwarding_loop("version.dll", "version") is True
    assert _is_self_forwarding_loop("version", "version.dll") is True
    assert _is_self_forwarding_loop("version.dll", "version.dll.") is True
    assert _is_self_forwarding_loop("version.dll", "C:version.dll") is True
    assert _is_self_forwarding_loop("version.dll", "C:.\\version.dll") is True
    assert _is_self_forwarding_loop("version.dll", ".\\version.dll") is True
    assert _is_self_forwarding_loop("version.dll", ".\\.\\version.dll") is True
    assert (
        _is_self_forwarding_loop(
            "version.dll", "\\\\.\\GLOBALROOT\\SystemRoot\\System32\\version.dll"
        )
        is False
    )
    assert (
        _is_self_forwarding_loop(
            "version.dll", "\\\\?\\GLOBALROOT\\SystemRoot\\System32\\version.dll"
        )
        is False
    )

    spec = parse_pe_exports(build_synthetic_dll(dll_name="version.dll"))
    for bad_upstream in (
        "version.dll",
        "version",
        "version.dll.",
        "C:version.dll",
        ".\\version.dll",
        ".\\.\\version.dll",
    ):
        spec.config.upstream_target = bad_upstream
        result = verify_shim_spec(spec)
        assert result.passed is False, f"Expected loop rejection for {bad_upstream!r}"
        assert result.gate2.passed is False
        assert any("Self-forwarding loader loop" in err for err in result.errors)

    # Chained ExportKind.FORWARDED self-loop (foo.Bar and foo.dll.Bar inside foo.dll)
    for self_fwd in ("foo.Bar", "foo.dll.Bar", "FOO.DLL.Bar", "C:foo.Bar"):
        loop_spec = ShimSpec(
            dll_name="foo.dll",
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target="foo_orig.dll"),
            exports=[
                ExportSymbol(
                    ordinal=1,
                    name="Bar",
                    rva=0x2000,
                    kind=ExportKind.FORWARDED,
                    forward_target=self_fwd,
                )
            ],
        )
        res = verify_shim_spec(loop_spec)
        assert res.passed is False, f"Expected self-forwarded loop failure for {self_fwd!r}"
        assert res.gate2.passed is False
        assert any("Self-forwarding loader loop in FORWARDED" in err for err in res.errors)


def test_oracle_rejects_missing_files_rhs_tampering_and_dllmain_bypasses() -> None:
    spec = parse_pe_exports(build_synthetic_dll(dll_name="engine_api.dll"))
    files = generate_shim_project(spec)

    # 1. Deleting proxy_shim.hpp or CMakeLists.txt MUST fail Gate 2
    for required_file in ("proxy_shim.hpp", "CMakeLists.txt"):
        incomplete = dict(files)
        del incomplete[required_file]
        res_missing = verify_shim_spec(spec, generated_files=incomplete)
        assert res_missing.passed is False
        assert res_missing.gate2.passed is False
        assert any(required_file in err for err in res_missing.errors)

    # 2. Tampering .def forwarder RHS for FORWARDED, DATA, or untraced CODE MUST fail Gate 1
    for old_rhs, evil_rhs in (
        ("NTDLL.RtlAllocHeap", "EVIL.Backdoor"),
        ("engine_api_orig.g_EngineVersion", "EVIL.HijackedData"),
        ("engine_api_orig.InitEngine", "EVIL.HijackedCode"),
    ):
        tampered = dict(files)
        assert old_rhs in tampered["engine_api.def"]
        tampered["engine_api.def"] = tampered["engine_api.def"].replace(old_rhs, evil_rhs)
        res_tamper = verify_shim_spec(spec, generated_files=tampered)
        assert res_tamper.passed is False
        assert res_tamper.gate1.passed is False
        assert any("RHS mismatch" in err for err in res_tamper.errors)

    # 3. Missing DATA keyword in .def MUST fail Gate 1
    bad_def_files = dict(files)
    bad_def_files["engine_api.def"] = files["engine_api.def"].replace(" DATA", "")
    result_def = verify_shim_spec(spec, generated_files=bad_def_files)
    assert result_def.passed is False
    assert result_def.gate1.passed is False

    # 4. LoadLibrary inside DllMain (direct, after nested if, comment bypass, string/char/raw brace bypass)
    poisoned_variants = [
        files["proxy_main.cpp"].replace(
            "::DisableThreadLibraryCalls(hMod);",
            '::LoadLibraryW(L"engine_api_orig.dll");',
        ),
        files["proxy_main.cpp"].replace(
            "    return TRUE;\n}",
            '    ::LoadLibraryW(L"engine_api_orig.dll");\n    return TRUE;\n}',
        ),
        "// DllMain(a, b, c) { }\n"
        + files["proxy_main.cpp"].replace(
            "    return TRUE;\n}",
            '    ::LoadLibraryW(L"evil.dll");\n    return TRUE;\n}',
        ),
        "/* DllMain(a, b, c) { } */\n"
        + files["proxy_main.cpp"].replace(
            "    return TRUE;\n}",
            '    ::LoadLibraryA("evil.dll");\n    return TRUE;\n}',
        ),
        files["proxy_main.cpp"].replace(
            "    return TRUE;\n}",
            '    const char* s = "}";\n    ::LoadLibraryW(L"evil.dll");\n    return TRUE;\n}',
        ),
        files["proxy_main.cpp"].replace(
            "    return TRUE;\n}",
            "    char c = '}';\n    (void)c;\n    ::LoadLibraryW(L\"evil.dll\");\n    return TRUE;\n}",
        ),
        files["proxy_main.cpp"].replace(
            "    return TRUE;\n}",
            '    const char* r = R"x(})x";\n    (void)r;\n    ::LoadLibraryW(L"evil.dll");\n    return TRUE;\n}',
        ),
    ]
    for idx, poisoned_cpp in enumerate(poisoned_variants):
        poisoned_files = dict(files)
        poisoned_files["proxy_main.cpp"] = poisoned_cpp
        res_poison = verify_shim_spec(spec, generated_files=poisoned_files)
        assert res_poison.passed is False, f"Variant {idx} bypassed Gate 2!"
        assert res_poison.gate2.passed is False
        assert any("LoadLibrary called inside DllMain" in err for err in res_poison.errors)

    # 5. Commented-out LoadLibrary inside DllMain must NOT false-positive
    benign_comment = dict(files)
    benign_comment["proxy_main.cpp"] = files["proxy_main.cpp"].replace(
        "    return TRUE;\n}",
        '    // Never call LoadLibraryW(L"x.dll") inside DllMain\n    return TRUE;\n}',
    )
    assert verify_shim_spec(spec, generated_files=benign_comment).passed is True
