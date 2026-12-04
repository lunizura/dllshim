from __future__ import annotations

import pytest

from dllshim.codegen_cpp import (
    _escape_cpp_str,
    generate_shim_project,
    is_symbol_traced,
    normalize_forward_module,
)
from dllshim.errors import ShimValidationError
from dllshim.models import ExportKind, ExportSymbol, ProxyConfig, ShimSpec, validate_shim_spec
from dllshim.oracle import verify_shim_spec
from dllshim.pe_exports import parse_pe_exports
from dllshim.report_html import render_html_report
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll


def test_normalize_forward_module_valid_and_rejections() -> None:
    assert (
        normalize_forward_module("\\\\.\\GLOBALROOT\\SystemRoot\\System32\\version.dll")
        == "\\\\.\\GLOBALROOT\\SystemRoot\\System32\\version"
    )
    assert (
        normalize_forward_module("\\\\?\\GLOBALROOT\\SystemRoot\\System32\\version.dll")
        == "\\\\?\\GLOBALROOT\\SystemRoot\\System32\\version"
    )
    assert normalize_forward_module("engine_api_orig.dll") == "engine_api_orig"
    assert normalize_forward_module("C:\\custom\\mod.bin") == "C:\\custom\\mod.bin"

    # Degenerate empty-prefix targets and spaces must be rejected
    for bad in ("", "   ", ".dll", "\\", "/", "C:\\dir\\.dll", "version.dll.", "."):
        with pytest.raises(ShimValidationError):
            normalize_forward_module(bad)

    with pytest.raises(ShimValidationError, match="whitespace"):
        normalize_forward_module(r"C:\Program Files\MyApp\app_orig.dll")


def test_codegen_def_cpp_and_cmake_with_mangled_noname_data_and_forwarder() -> None:
    dll_bytes = build_synthetic_dll(
        dll_name="engine_api.dll",
        ordinal_base=10,
        exports=[
            SyntheticExport(ordinal=10, name="InitEngine", kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=11,
                name="?CreateEngine@sim@@YAPEAXH@Z",
                kind=ExportKind.CODE,
            ),
            SyntheticExport(ordinal=13, name=None, kind=ExportKind.CODE),
            SyntheticExport(ordinal=14, name="g_SharedState", kind=ExportKind.DATA, data_value=99),
            SyntheticExport(
                ordinal=15,
                name="SleepChain",
                kind=ExportKind.FORWARDED,
                forward_target="KERNEL32.Sleep",
            ),
        ],
    )
    spec = parse_pe_exports(dll_bytes)
    spec.config.mode = "trace"
    files = generate_shim_project(spec)

    assert set(files.keys()) == {
        "proxy_shim.hpp",
        "proxy_main.cpp",
        "engine_api.def",
        "CMakeLists.txt",
    }

    def_txt = files["engine_api.def"]
    assert 'LIBRARY "engine_api.dll"' in def_txt
    assert "InitEngine = __shim_wrap_10 @10" in def_txt
    assert "?CreateEngine@sim@@YAPEAXH@Z = __shim_wrap_11 @11" in def_txt
    assert "__noname_traced_13 = __shim_wrap_13 @13 NONAME" in def_txt
    assert "g_SharedState = engine_api_orig.g_SharedState @14 DATA" in def_txt
    assert "SleepChain = KERNEL32.Sleep @15" in def_txt

    cpp_txt = files["proxy_main.cpp"]
    assert "__shim_wrap_10(" in cpp_txt
    assert "__shim_wrap_11(" in cpp_txt
    assert "__shim_wrap_13(" in cpp_txt
    assert "__shim_wrap_14" not in cpp_txt
    assert "__shim_wrap_15" not in cpp_txt
    assert '::dllshim_rt::resolve_export("?CreateEngine@sim@@YAPEAXH@Z", 11u)' in cpp_txt
    assert "::dllshim_rt::resolve_export(nullptr, 13u)" in cpp_txt
    assert "DisableThreadLibraryCalls" in cpp_txt

    hpp_txt = files["proxy_shim.hpp"]
    assert "LoadLibraryW(kUpstreamDllPath)" in hpp_txt
    assert "thread_local bool in_trace = false;" in hpp_txt
    assert "SetLastError(saved_error)" in hpp_txt
    assert "DLLSHIM_TRACE_PATH" in hpp_txt

    cmake_txt = files["CMakeLists.txt"]
    assert "set(CMAKE_CXX_STANDARD 20)" in cmake_txt
    assert "engine_api.def" in cmake_txt
    assert "lib.exe" in cmake_txt
    assert "EXTERNAL_OBJECT TRUE GENERATED TRUE" in cmake_txt
    assert "/utf-8" in cmake_txt

    dotted_spec = parse_pe_exports(build_synthetic_dll(dll_name="my-api.v2.dll"))
    dotted_cmake = generate_shim_project(dotted_spec)["CMakeLists.txt"]
    assert "add_library(my_api_v2 SHARED" in dotted_cmake
    assert 'OUTPUT_NAME "my-api.v2"' in dotted_cmake


def test_codegen_rejects_cmake_and_def_injection_while_preserving_valid_symbols() -> None:
    # 1. Valid PE symbol names (C++ decorated, fastcall, cdecl, ordinal forwarder, \\?\GLOBALROOT)
    valid_spec = ShimSpec(
        dll_name="safe_api.dll",
        arch="x64",
        ordinal_base=1,
        image_base=0x180000000,
        config=ProxyConfig(
            mode="trace",
            upstream_target=r"\\?\GLOBALROOT\SystemRoot\System32\safe_api_orig.dll",
        ),
        exports=[
            ExportSymbol(ordinal=1, name="?Foo@Bar@@YAHXZ", rva=0x1000, kind=ExportKind.CODE),
            ExportSymbol(ordinal=2, name="@fast@4", rva=0x1010, kind=ExportKind.CODE),
            ExportSymbol(ordinal=3, name="_cdecl", rva=0x1020, kind=ExportKind.CODE),
            ExportSymbol(
                ordinal=4,
                name="OrdFwd",
                rva=0x2000,
                kind=ExportKind.FORWARDED,
                forward_target="KERNEL32.#42",
            ),
        ],
    )
    validate_shim_spec(valid_spec)
    assert verify_shim_spec(valid_spec).passed is True

    # 2. Malicious PE internal_name attempting CMakeLists.txt RCE must be rejected even in trace mode
    evil_name = 'x")\nexecute_process(COMMAND calc.exe)\n#.dll'
    evil_pe = build_synthetic_dll(
        dll_name=evil_name,
        ordinal_base=1,
        exports=[SyntheticExport(ordinal=1, name="Foo", kind=ExportKind.CODE)],
    )
    evil_spec = parse_pe_exports(evil_pe)
    evil_spec.config.mode = "trace"
    evil_spec.config.upstream_target = "safe_orig.dll"
    with pytest.raises(ShimValidationError):
        generate_shim_project(evil_spec)
    assert verify_shim_spec(evil_spec).passed is False

    # 3. Injection characters in dll_name, sym.name, sym.forward_target, and upstream_target
    for bad_dll in (
        "a;b.dll",
        "a$(cmd).dll",
        'a"b.dll',
        "a'b.dll",
        "a`b.dll",
        "a{b}.dll",
        "a b.dll",
        "a\x00b.dll",
        "../evil.dll",
        r"sub\evil.dll",
    ):
        bad_spec = ShimSpec(
            dll_name=bad_dll,
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target="safe_orig.dll"),
            exports=[ExportSymbol(ordinal=1, name="Ok", rva=0x1000, kind=ExportKind.CODE)],
        )
        with pytest.raises(ShimValidationError):
            generate_shim_project(bad_spec)

    # MSVC template-instantiation manglings legitimately contain '$' and
    # must generate cleanly (regression: '$' used to be rejected outright).
    template_spec = ShimSpec(
        dll_name="tmpl.dll",
        arch="x64",
        ordinal_base=1,
        image_base=0x180000000,
        config=ProxyConfig(mode="trace", upstream_target="tmpl_orig.dll"),
        exports=[
            ExportSymbol(
                ordinal=1,
                name="??0?$basic_string@DU?$char_traits@D@std@@QAE@XZ",
                rva=0x1000,
                kind=ExportKind.CODE,
            ),
            ExportSymbol(
                ordinal=2,
                name="FwdTmpl",
                rva=0x2000,
                kind=ExportKind.FORWARDED,
                forward_target="OTHER.??0?$Foo@H@@QAE@XZ",
            ),
        ],
    )
    assert verify_shim_spec(template_spec).passed is True

    for bad_sym in (
        "Foo\nBar",
        'Foo"Bar',
        "Foo;Bar",
        "Foo(Bar)",
        "Foo`Bar",
        "Foo{Bar}",
        "Foo Bar",
        "Foo\x00Bar",
        "Foo\x1b[31mBar",
        "Foo\x9bBar",
        "Foo#Bar",
        "Foo/Bar",
        "Foo:Bar",
        "Foo[1]",
        "Foo|Bar",
        "Foo%Bar",
        "Foo&Bar",
        "Foo*Bar",
        "Foo,Bar",
        "Foo!Bar",
        "Foo~Bar",
        "Foo\\Bar",
        "FooéBar",
        "Foo�Bar",
    ):
        bad_name_spec = ShimSpec(
            dll_name="ok.dll",
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target="ok_orig.dll"),
            exports=[ExportSymbol(ordinal=1, name=bad_sym, rva=0x1000, kind=ExportKind.CODE)],
        )
        with pytest.raises(ShimValidationError):
            generate_shim_project(bad_name_spec)

        bad_fwd_spec = ShimSpec(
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
                    forward_target=f"KERNEL32.{bad_sym}",
                )
            ],
        )
        with pytest.raises(ShimValidationError):
            generate_shim_project(bad_fwd_spec)

    for bad_up in (
        'orig"evil.dll',
        "orig;evil.dll",
        "orig$(id).dll",
        "orig`id`.dll",
        "orig\nevil.dll",
        "orig\x00evil.dll",
        r"C:\Program Files\App\orig.dll",
        ".dll",
    ):
        bad_up_spec = ShimSpec(
            dll_name="ok.dll",
            arch="x64",
            ordinal_base=1,
            image_base=0x180000000,
            config=ProxyConfig(mode="forward", upstream_target=bad_up),
            exports=[ExportSymbol(ordinal=1, name="Ok", rva=0x1000, kind=ExportKind.CODE)],
        )
        with pytest.raises(ShimValidationError):
            generate_shim_project(bad_up_spec)


def test_codegen_trace_filter_case_sensitivity_trace_enabled_and_forward_mode() -> None:
    dll_bytes = build_synthetic_dll(
        dll_name="filter_test.dll",
        ordinal_base=1,
        exports=[
            SyntheticExport(ordinal=1, name="AlphaCall", kind=ExportKind.CODE),
            SyntheticExport(ordinal=2, name="BetaCall", kind=ExportKind.CODE),
            SyntheticExport(ordinal=3, name=None, kind=ExportKind.CODE),
        ],
    )
    spec = parse_pe_exports(dll_bytes)
    spec.config.mode = "trace"
    # Cross-platform deterministic case-sensitive matching (fnmatchcase)
    spec.config.trace_filter = ["alpha*"]
    assert is_symbol_traced(spec, spec.exports[0]) is False

    spec.config.trace_filter = ["Alpha*", "#3"]
    files = generate_shim_project(spec)
    def_txt = files["filter_test.def"]
    assert "AlphaCall = __shim_wrap_1 @1" in def_txt
    assert "BetaCall = filter_test_orig.BetaCall @2" in def_txt
    assert "__noname_traced_3 = __shim_wrap_3 @3 NONAME" in def_txt

    # Explicit per-symbol trace_enabled=True opts in even when not matched by trace_filter
    spec.exports[1].trace_enabled = True
    assert is_symbol_traced(spec, spec.exports[1]) is True

    spec.config.mode = "forward"
    fwd_files = generate_shim_project(spec)
    assert "__shim_wrap_" not in fwd_files["proxy_main.cpp"]
    assert "__noname_pass_3 = filter_test_orig.#3 @3 NONAME" in fwd_files["filter_test.def"]


def test_escape_cpp_str_handles_nul_and_control_chars_without_hex_greediness() -> None:
    escaped = _escape_cpp_str('a\x00b\x007\x1b\x7f\\"\n\r\t')
    assert "\x00" not in escaped
    assert "\x1b" not in escaped
    assert "\x7f" not in escaped
    assert escaped == r"a\000b\0007\033\177\\\"\n\r\t"


def test_html_inspector_valid_oracle_pass_and_xss_escaping() -> None:
    # 1. Valid spec renders dark-mode inspector with ORACLE PASS (100.0/100) and all badges/tabs
    valid_spec = parse_pe_exports(
        build_synthetic_dll(
            dll_name="clean_api.dll",
            ordinal_base=1,
            exports=[
                SyntheticExport(ordinal=1, name="AlphaCall", kind=ExportKind.CODE),
                SyntheticExport(ordinal=2, name="BetaCall", kind=ExportKind.CODE),
                SyntheticExport(ordinal=3, name="g_Data", kind=ExportKind.DATA, data_value=7),
                SyntheticExport(
                    ordinal=4,
                    name="ChainSym",
                    kind=ExportKind.FORWARDED,
                    forward_target="KERNEL32.Sleep",
                ),
            ],
        )
    )
    valid_spec.config.mode = "trace"
    valid_spec.config.trace_filter = ["Alpha*"]
    valid_oracle = verify_shim_spec(valid_spec)
    assert valid_oracle.passed is True
    assert valid_oracle.score == 100.0

    valid_page = render_html_report(valid_spec, oracle_result=valid_oracle)
    assert "#0f172a" in valid_page
    assert "ORACLE PASS (100.0/100)" in valid_page
    assert "TRACED" in valid_page
    assert "OS_FORWARD" in valid_page
    assert "DATA_FORWARD" in valid_page
    assert "CHAIN_FORWARD" in valid_page
    assert "clean_api.def" in valid_page

    # 2. Raw unvalidated XSS spec is rejected by codegen & Oracle, yet HTML stays 100% XSS-escaped
    xss_name = '<script>alert("xss")</script>'
    xss_fwd = 'EVIL.dll"><img src=x onerror=alert(1)>'
    xss_spec = ShimSpec(
        dll_name='bad"<svg onload=alert(1)>.dll',
        arch="x64",
        ordinal_base=1,
        image_base=0x180000000,
        config=ProxyConfig(
            mode="trace",
            upstream_target="safe_orig.dll",
            trace_log_path='trace"><script>.jsonl',
        ),
        exports=[
            ExportSymbol(ordinal=1, name=xss_name, rva=0x1000, kind=ExportKind.CODE),
            ExportSymbol(ordinal=2, name="g_Data", rva=0x3000, kind=ExportKind.DATA),
            ExportSymbol(
                ordinal=3,
                name="ChainSym",
                rva=0x2000,
                kind=ExportKind.FORWARDED,
                forward_target=xss_fwd,
            ),
            ExportSymbol(ordinal=4, name=None, rva=0x1020, kind=ExportKind.CODE),
        ],
    )

    with pytest.raises(ShimValidationError):
        generate_shim_project(xss_spec)
    assert verify_shim_spec(xss_spec).passed is False

    page = render_html_report(xss_spec)
    assert "#0f172a" in page
    assert "ORACLE FAIL" in page
    assert "TRACED" in page
    assert "DATA_FORWARD" in page
    assert "CHAIN_FORWARD" in page
    assert '<script>alert("xss")</script>' not in page
    assert "<img src=x onerror=alert(1)>" not in page
    assert "<svg onload=alert(1)>" not in page
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in page
