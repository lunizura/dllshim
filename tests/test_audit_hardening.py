"""Regression tests from the 2026-12-12 audit of dllshim.

Covers: terminal-escape injection via `exports`, export-directory size
overflow, ghost named exports, JSON parser robustness, HTML control-char
sanitization, input-size caps, and seeded mutation fuzzing.
"""

from __future__ import annotations

import random
import struct
from pathlib import Path

import pytest

from dllshim.cli import main as cli_main
from dllshim.codegen_cpp import generate_shim_project
from dllshim.errors import DllShimError, PeFormatError, ShimValidationError
from dllshim.models import (
    ExportKind,
    ExportSymbol,
    ProxyConfig,
    ShimSpec,
    sanitize_display_text,
    validate_shim_spec,
)
from dllshim.oracle import verify_shim_spec
from dllshim.pe_exports import parse_pe_exports
from dllshim.report_html import render_html_report
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll

ESC = "\x1b"


def _patch_export_dir_size(dll: bytearray, size: int) -> None:
    e_lfanew = struct.unpack_from("<I", dll, 0x3C)[0]
    dd_off = e_lfanew + 4 + 20 + 112  # PE32+ data directory 0
    struct.pack_into("<I", dll, dd_off + 4, size)


def test_cli_exports_sanitizes_terminal_escapes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dll = build_synthetic_dll(
        dll_name=f"evil{ESC}]8;;http://example.invalid{ESC}\\link.dll",
        exports=[
            SyntheticExport(ordinal=1, name=f"Foo{ESC}[31mRED{ESC}[0m", kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=2,
                name="Bar",
                kind=ExportKind.FORWARDED,
                forward_target=f"KERNEL32.Sleep{ESC}[2J",
            ),
        ],
    )
    dll_path = tmp_path / "evil.dll"
    dll_path.write_bytes(dll)
    assert cli_main(["exports", str(dll_path)]) == 0
    out = capsys.readouterr().out
    assert ESC not in out
    assert "\\x1b[31mRED" in out  # rendered visibly, not executed by terminal
    # Codegen must still refuse the hostile spec outright.
    with pytest.raises(ShimValidationError):
        generate_shim_project(parse_pe_exports(dll))


def test_sanitize_display_text_escapes_controls_and_bidi() -> None:
    assert sanitize_display_text("plain Name_1") == "plain Name_1"
    assert sanitize_display_text(f"a{ESC}[31mb") == "a\\x1b[31mb"
    assert sanitize_display_text("a\x9bb\x7fc\nd\te") == "a\\x9bb\\x7fc\\x0ad\\x09e"
    assert sanitize_display_text("a\u202eb") == "a\\u202eb"


def test_export_directory_size_overflow_rejected() -> None:
    for bad_size in (0xFFFFFFFF, 0x7FFFFFFF):
        dll = bytearray(build_synthetic_dll(dll_name="big.dll"))
        _patch_export_dir_size(dll, bad_size)
        with pytest.raises(PeFormatError, match="Export Directory"):
            parse_pe_exports(bytes(dll))


def test_named_export_pointing_at_null_eat_slot_rejected() -> None:
    dll = bytearray(
        build_synthetic_dll(
            dll_name="hole.dll",
            exports=[
                SyntheticExport(ordinal=1, name="Alpha", kind=ExportKind.CODE),
                SyntheticExport(ordinal=3, name="Ghost", kind=ExportKind.CODE),
            ],
        )
    )
    # Zero the EAT slot for ordinal 3 (index 2). .rdata is section 1.
    e_lfanew = struct.unpack_from("<I", dll, 0x3C)[0]
    sec1_off = e_lfanew + 24 + 240 + 40
    rdata_file_off = struct.unpack_from("<I", dll, sec1_off + 20)[0]
    addr_funcs_rva = struct.unpack_from("<I", dll, rdata_file_off + 28)[0]
    rdata_rva = struct.unpack_from("<I", dll, sec1_off + 12)[0]
    eat_off = rdata_file_off + (addr_funcs_rva - rdata_rva)
    struct.pack_into("<I", dll, eat_off + 2 * 4, 0)
    with pytest.raises(PeFormatError, match="Ghost"):
        parse_pe_exports(bytes(dll))


def test_shim_spec_json_robustness() -> None:
    deep = (
        '{"dll_name":"x.dll","arch":"x64","ordinal_base":1,"image_base":0,'
        '"config":{},"exports":' + "[" * 10000 + "]" * 10000 + "}"
    )
    with pytest.raises(ShimValidationError):
        ShimSpec.from_json(deep)
    huge_int = (
        '{"dll_name":"x.dll","arch":"x64","ordinal_base":'
        + "9" * 10000
        + ',"image_base":0,"config":{},"exports":[]}'
    )
    with pytest.raises(ShimValidationError):
        ShimSpec.from_json(huge_int)
    too_many = {
        "dll_name": "x.dll",
        "arch": "x64",
        "ordinal_base": 1,
        "image_base": 0,
        "config": {"mode": "forward", "upstream_target": "x_orig.dll"},
        "exports": [
            {"ordinal": 1, "name": "A", "rva": 0x1000, "kind": "code"} for _ in range(70000)
        ],
    }
    with pytest.raises(ShimValidationError, match="distinct ordinals"):
        ShimSpec.from_dict(too_many)


def test_html_report_sanitizes_control_chars() -> None:
    spec = ShimSpec(
        dll_name="ok.dll",
        arch="x64",
        ordinal_base=1,
        image_base=0x180000000,
        config=ProxyConfig(mode="forward", upstream_target="ok_orig.dll"),
        exports=[
            ExportSymbol(ordinal=1, name=f"Foo{ESC}[31m", rva=0x1000, kind=ExportKind.CODE),
        ],
    )
    page = render_html_report(spec, generated_files={})
    assert ESC not in page
    assert "Foo\\x1b[31m" in page


def test_oversized_export_name_and_trace_filter_caps() -> None:
    dll = build_synthetic_dll(
        dll_name="long.dll",
        exports=[SyntheticExport(ordinal=1, name="A" * 20000, kind=ExportKind.CODE)],
    )
    with pytest.raises(PeFormatError, match="maximum PE string length"):
        parse_pe_exports(dll)

    spec = parse_pe_exports(build_synthetic_dll())
    spec.config.trace_filter = ["*"] * 65
    with pytest.raises(ShimValidationError, match="trace_filter"):
        validate_shim_spec(spec)
    spec.config.trace_filter = ["a" * 513]
    with pytest.raises(ShimValidationError, match="trace_filter"):
        validate_shim_spec(spec)
    spec.config.trace_filter = [f"bad{ESC}pattern"]
    with pytest.raises(ShimValidationError, match="trace_filter"):
        validate_shim_spec(spec)


def test_upstream_target_charset_tightening() -> None:
    def spec_with_upstream(upstream: str) -> ShimSpec:
        return ShimSpec(
            dll_name="ok.dll",
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target=upstream),
            exports=[ExportSymbol(ordinal=1, name="Ok", rva=0x1000, kind=ExportKind.CODE)],
        )

    for good in (
        "ok_orig.dll",
        r"\\.\GLOBALROOT\SystemRoot\System32\version.dll",
        r"\\?\GLOBALROOT\SystemRoot\System32\version.dll",
        r"C:\custom\mod.bin",
        r"sub\dir\ok_orig.dll",
        "../ok_orig.dll",
        "PROGRA~1/ok_orig.dll",
    ):
        validate_shim_spec(spec_with_upstream(good))
    for bad in (
        "ok#1.dll",
        "ok@1.dll",
        "ok[1].dll",
        "ok|evil.dll",
        "ok?.dll",
        "ok.dll:stream",
        "ok%PATH%.dll",
        "ok&evil.dll",
    ):
        with pytest.raises(ShimValidationError):
            validate_shim_spec(spec_with_upstream(bad))


def test_forward_target_structure_validation() -> None:
    def spec_with_fwd(target: str) -> ShimSpec:
        return ShimSpec(
            dll_name="ok.dll",
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target="ok_orig.dll"),
            exports=[
                ExportSymbol(
                    ordinal=1,
                    name="Ok",
                    rva=0x2000,
                    kind=ExportKind.FORWARDED,
                    forward_target=target,
                )
            ],
        )

    for good in ("KERNEL32.Sleep", "KERNEL32.#42", "api-ms-win-core-file-l1-1-0.CreateFileW"):
        validate_shim_spec(spec_with_fwd(good))
    for bad in ("KERNEL32.#0", "KERNEL32.#70000", "KERNEL32.#x", ".Sleep", "KERNEL32.", "NoDot"):
        with pytest.raises(ShimValidationError):
            validate_shim_spec(spec_with_fwd(bad))


def test_seeded_mutation_fuzz_never_crashes() -> None:
    base = build_synthetic_dll()
    rng = random.Random(20261212)
    for trial in range(600):
        data = bytearray(base)
        mode = trial % 4
        if mode == 0:
            for _ in range(rng.randint(1, 40)):
                data[rng.randrange(len(data))] = rng.randrange(256)
        elif mode == 1:
            for _ in range(rng.randint(1, 8)):
                off = rng.randrange(0, 0x400 - 4)
                struct.pack_into(
                    "<I",
                    data,
                    off,
                    rng.choice([0, 1, 0xFFFFFFFF, 0x7FFFFFFF, rng.randrange(2**32)]),
                )
        elif mode == 2:
            data = data[: rng.randrange(len(data))]
        else:
            for _ in range(rng.randint(1, 60)):
                off = rng.randrange(0x400, len(data))
                data[off] = rng.choice([0, 0x1B, 0x3B, 0x3D, 0x22, 0x0A, 0xFF, rng.randrange(256)])
        try:
            spec = parse_pe_exports(bytes(data))
        except DllShimError:
            continue
        # Downstream stages may reject, but must never crash untyped.
        try:
            files = generate_shim_project(spec)
        except DllShimError:
            files = {}
        verify_shim_spec(spec, files)
        render_html_report(spec, generated_files=files)
        spec.to_json()


def test_html_code_tabs_preserve_newlines() -> None:
    spec = parse_pe_exports(build_synthetic_dll(dll_name="tabs.dll"))
    files = generate_shim_project(spec)
    page = render_html_report(spec, generated_files=files)
    # Generated artifacts must render as readable multi-line code, not as
    # literal \x0a escapes (sanitization preserves whitespace in HTML).
    assert "InitEngine = tabs_orig.InitEngine" in page
    assert "\\x0a" not in page


def test_large_export_surface_verifies_quickly() -> None:
    # Regression: Gate 1 used to substring-scan the whole proxy_main.cpp per
    # export and Gate 2 stripped C++ char-by-char in Python, so verifying
    # 8k exports took ~23s (20k: ~100s). Both are linear now (<1s here);
    # the bound is deliberately generous for slow CI machines.
    import time

    exports = [
        SyntheticExport(ordinal=i + 1, name=f"Func{i:05d}", kind=ExportKind.CODE)
        for i in range(8000)
    ]
    spec = parse_pe_exports(build_synthetic_dll(dll_name="big.dll", exports=exports))
    spec.config.mode = "trace"
    start = time.monotonic()
    files = generate_shim_project(spec)
    result = verify_shim_spec(spec, files)
    elapsed = time.monotonic() - start
    assert result.passed is True
    assert elapsed < 10.0, f"generate+verify of 8000 exports took {elapsed:.1f}s"
