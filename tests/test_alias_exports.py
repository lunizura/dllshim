"""Alias exports: several names bound to one ordinal/RVA must survive the
full parse -> spec JSON -> codegen -> oracle -> HTML/CLI pipeline instead of
being silently dropped (leaving phantom NONAME ordinals behind).
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from dllshim.cli import main as cli_main
from dllshim.codegen_cpp import generate_shim_project, is_symbol_traced
from dllshim.errors import ShimValidationError
from dllshim.models import ExportKind, ExportSymbol, ProxyConfig, ShimSpec, validate_shim_spec
from dllshim.oracle import verify_shim_spec
from dllshim.pe_exports import parse_pe_exports
from dllshim.report_html import render_html_report
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll


def _alias_dll() -> bytes:
    return build_synthetic_dll(
        dll_name="alias_api.dll",
        ordinal_base=1,
        exports=[
            SyntheticExport(
                ordinal=1,
                name="Alpha",
                kind=ExportKind.CODE,
                aliases=("AlphaAlias", "AlphaOldName"),
            ),
            SyntheticExport(
                ordinal=2,
                name="g_State",
                kind=ExportKind.DATA,
                data_value=7,
                aliases=("g_StateAlias",),
            ),
            SyntheticExport(
                ordinal=3,
                name="HeapAllocProxy",
                kind=ExportKind.FORWARDED,
                forward_target="NTDLL.RtlAllocHeap",
                aliases=("HeapAllocProxyAlias",),
            ),
            SyntheticExport(ordinal=4, name=None, kind=ExportKind.CODE),
        ],
    )


def test_parse_preserves_aliases_for_code_data_and_forwarded() -> None:
    spec = parse_pe_exports(_alias_dll())
    by_ord = {sym.ordinal: sym for sym in spec.exports}
    assert list(by_ord) == [1, 2, 3, 4]  # no phantom NONAME ordinals
    assert by_ord[1].all_names == ["Alpha", "AlphaAlias", "AlphaOldName"]
    assert by_ord[2].aliases == ["g_StateAlias"]
    assert by_ord[2].kind == ExportKind.DATA
    assert by_ord[3].aliases == ["HeapAllocProxyAlias"]
    assert by_ord[3].kind == ExportKind.FORWARDED
    assert by_ord[4].name is None and by_ord[4].aliases == []
    # JSON roundtrip is lossless, and pre-alias JSON (no "aliases" key) loads.
    assert ShimSpec.from_json(spec.to_json()) == spec
    legacy = spec.to_dict()
    for entry in legacy["exports"]:
        del entry["aliases"]
    assert all(sym.aliases == [] for sym in ShimSpec.from_dict(legacy).exports)


def test_parse_hand_patched_alias_name_table() -> None:
    # Two independent names repointed at one EAT slot, as in real-world DLLs
    # (e.g. renamed APIs kept for compatibility).
    dll = bytearray(
        build_synthetic_dll(
            dll_name="patched.dll",
            exports=[
                SyntheticExport(ordinal=1, name="NewName", kind=ExportKind.CODE),
                SyntheticExport(ordinal=2, name="OldName", kind=ExportKind.CODE),
            ],
        )
    )
    e_lfanew = struct.unpack_from("<I", dll, 0x3C)[0]
    sec1_off = e_lfanew + 24 + 240 + 40  # .rdata
    rdata_rva = struct.unpack_from("<I", dll, sec1_off + 12)[0]
    rdata_file_off = struct.unpack_from("<I", dll, sec1_off + 20)[0]
    addr_ords_rva = struct.unpack_from("<I", dll, rdata_file_off + 36)[0]
    ords_off = rdata_file_off + (addr_ords_rva - rdata_rva)
    # Name table is sorted: [NewName, OldName]; point OldName at slot 0 too.
    struct.pack_into("<H", dll, ords_off + 1 * 2, 0)
    spec = parse_pe_exports(bytes(dll))
    # Ordinal 2's EAT slot still exists as a NONAME export; ordinal 1 gains
    # the alias instead of OldName vanishing.
    by_ord = {sym.ordinal: sym for sym in spec.exports}
    assert by_ord[1].all_names == ["NewName", "OldName"]
    assert by_ord[2].name is None


def test_codegen_and_oracle_alias_routing_all_modes() -> None:
    spec = parse_pe_exports(_alias_dll())
    files = generate_shim_project(spec)  # forward mode
    def_text = files["alias_api.def"]
    assert "Alpha = alias_api_orig.Alpha @1" in def_text
    assert "AlphaAlias = alias_api_orig.AlphaAlias @1" in def_text
    assert "AlphaOldName = alias_api_orig.AlphaOldName @1" in def_text
    assert "g_State = alias_api_orig.g_State @2 DATA" in def_text
    assert "g_StateAlias = alias_api_orig.g_StateAlias @2 DATA" in def_text
    assert "HeapAllocProxy = NTDLL.RtlAllocHeap @3" in def_text
    assert "HeapAllocProxyAlias = NTDLL.RtlAllocHeap @3" in def_text
    assert verify_shim_spec(spec, files).passed is True

    spec.config.mode = "trace"
    files = generate_shim_project(spec)
    def_text = files["alias_api.def"]
    # All aliases of a traced ordinal share the single wrapper.
    assert "Alpha = __shim_wrap_1 @1" in def_text
    assert "AlphaAlias = __shim_wrap_1 @1" in def_text
    assert files["proxy_main.cpp"].count("__shim_wrap_1(") == 1
    assert verify_shim_spec(spec, files).passed is True

    # A trace filter matching only an alias still traces the ordinal.
    spec.config.trace_filter = ["AlphaOldName"]
    assert is_symbol_traced(spec, spec.exports[0]) is True
    files = generate_shim_project(spec)
    assert "Alpha = __shim_wrap_1 @1" in files["alias_api.def"]
    assert verify_shim_spec(spec, files).passed is True


def test_oracle_rejects_missing_or_tampered_alias_entries() -> None:
    spec = parse_pe_exports(_alias_dll())
    files = generate_shim_project(spec)

    dropped = dict(files)
    dropped["alias_api.def"] = "\n".join(
        line for line in files["alias_api.def"].splitlines() if "AlphaAlias" not in line
    )
    result = verify_shim_spec(spec, dropped)
    assert result.passed is False
    assert any("AlphaAlias" in err for err in result.errors)

    hijacked = dict(files)
    hijacked["alias_api.def"] = files["alias_api.def"].replace(
        "AlphaAlias = alias_api_orig.AlphaAlias @1",
        "AlphaAlias = EVIL.Backdoor @1",
    )
    result = verify_shim_spec(spec, hijacked)
    assert result.passed is False
    assert any("RHS mismatch" in err for err in result.errors)


def test_alias_validation_rules() -> None:
    def spec_with(sym: ExportSymbol) -> ShimSpec:
        return ShimSpec(
            dll_name="ok.dll",
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target="ok_orig.dll"),
            exports=[sym],
        )

    base = dict(ordinal=1, name="Alpha", rva=0x1000, kind=ExportKind.CODE)
    validate_shim_spec(spec_with(ExportSymbol(**base, aliases=["Beta"])))
    with pytest.raises(ShimValidationError, match="Duplicate"):
        validate_shim_spec(spec_with(ExportSymbol(**base, aliases=["Alpha"])))
    with pytest.raises(ShimValidationError, match="Duplicate"):
        validate_shim_spec(spec_with(ExportSymbol(**base, aliases=["Beta", "Beta"])))
    with pytest.raises(ShimValidationError):
        validate_shim_spec(spec_with(ExportSymbol(**base, aliases=["Bad;Name"])))
    with pytest.raises(ShimValidationError, match="NONAME"):
        validate_shim_spec(
            spec_with(
                ExportSymbol(ordinal=1, name=None, rva=0x1000, kind=ExportKind.CODE, aliases=["X"])
            )
        )


def test_alias_display_in_cli_and_html(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dll_path = tmp_path / "alias_api.dll"
    dll_path.write_bytes(_alias_dll())
    assert cli_main(["exports", str(dll_path)]) == 0
    out = capsys.readouterr().out
    assert "Alpha (aka AlphaAlias, AlphaOldName)" in out

    spec = parse_pe_exports(_alias_dll())
    page = render_html_report(spec)
    assert "aka AlphaAlias, AlphaOldName" in page
    assert "Alias Names" in page
