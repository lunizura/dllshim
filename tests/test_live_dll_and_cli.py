from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from dllshim.cli import main as cli_main
from dllshim.codegen_cpp import generate_shim_project
from dllshim.models import ExportKind
from dllshim.oracle import verify_shim_spec
from dllshim.pe_exports import parse_pe_exports_file
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll


def _find_vcvars64() -> Path | None:
    if shutil.which("cl") and shutil.which("lib"):
        return None
    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    vswhere = Path(program_files_x86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if vswhere.exists():
        proc = subprocess.run(
            [
                str(vswhere),
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        install_path = proc.stdout.strip()
        if install_path:
            candidate = Path(install_path) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
            if candidate.exists():
                return candidate
    for year in ("2022", "2019"):
        for edition in ("Enterprise", "Professional", "Community", "BuildTools"):
            candidate = (
                Path(program_files_x86)
                / "Microsoft Visual Studio"
                / year
                / edition
                / "VC"
                / "Auxiliary"
                / "Build"
                / "vcvars64.bat"
            )
            if candidate.exists():
                return candidate
    return None


def _run_msvc_batch(workdir: Path, commands: list[str]) -> subprocess.CompletedProcess[str]:
    vcvars = _find_vcvars64()
    if vcvars is None and not (shutil.which("cl") and shutil.which("lib")):
        pytest.skip("MSVC cl.exe / vcvars64.bat not available on this Windows host")
    prefix = f'call "{vcvars}" >nul && ' if vcvars is not None else ""
    joined = " && ".join(commands)
    bat_script = workdir / "_build.cmd"
    bat_script.write_text(f"@echo off\r\n{prefix}{joined}\r\n", encoding="ascii")
    return subprocess.run(
        ["cmd", "/c", str(bat_script)],
        cwd=workdir,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.skipif(
    os.name != "nt", reason="Live MSVC DLL compilation and WinDLL load require Windows"
)
def test_live_msvc_proxy_dll_trace_noname_and_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    orig_cpp = tmp_path / "target_orig.cpp"
    orig_def = tmp_path / "target_orig.def"
    orig_dll = tmp_path / "target_orig.dll"

    orig_cpp.write_text(
        """#include <cstdint>
#include <windows.h>

extern "C" std::int64_t AddValues(std::int64_t a, std::int64_t b) {
    return a + b;
}

extern "C" std::uint64_t XorSecret(std::uint64_t x) {
    return x ^ 0xA5A5ULL;
}

extern "C" std::uint64_t SetErrorAndZero(std::uint32_t code) {
    ::SetLastError(code);
    return 0ULL;
}

extern "C" int g_SharedCounter = 1337;

BOOL APIENTRY DllMain(HMODULE hMod, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        ::DisableThreadLibraryCalls(hMod);
    }
    return TRUE;
}
""",
        encoding="utf-8",
    )
    orig_def.write_text(
        'LIBRARY "target_orig.dll"\n'
        "EXPORTS\n"
        "    AddValues @2\n"
        "    XorSecret @5 NONAME\n"
        "    SetErrorAndZero @6\n"
        "    g_SharedCounter @8 DATA\n",
        encoding="ascii",
    )

    build_orig = _run_msvc_batch(
        tmp_path,
        [
            "cl /nologo /std:c++latest /O2 /W4 /WX /LD target_orig.cpp "
            "/Fe:target_orig.dll /link /DEF:target_orig.def"
        ],
    )
    assert build_orig.returncode == 0, (
        f"Failed compiling target_orig.dll:\n{build_orig.stdout}\n{build_orig.stderr}"
    )
    assert orig_dll.exists()

    # Parse real MSVC-compiled PE32+ DLL
    spec = parse_pe_exports_file(orig_dll)
    by_ord = {sym.ordinal: sym for sym in spec.exports}
    assert set(by_ord.keys()) == {2, 5, 6, 8}
    assert by_ord[2].name == "AddValues"
    assert by_ord[2].kind == ExportKind.CODE
    assert by_ord[5].name is None
    assert by_ord[5].kind == ExportKind.CODE
    assert by_ord[6].name == "SetErrorAndZero"
    assert by_ord[6].kind == ExportKind.CODE
    assert by_ord[8].name == "g_SharedCounter"
    assert by_ord[8].kind == ExportKind.DATA

    # Generate proxy in trace mode pointing to absolute path of target_orig.dll
    spec.config.mode = "trace"
    spec.config.upstream_target = str(orig_dll)
    trace_log = tmp_path / "trace.jsonl"
    spec.config.trace_log_path = str(trace_log)

    files = generate_shim_project(spec)
    oracle_res = verify_shim_spec(spec, files)
    assert oracle_res.passed is True

    shim_dir = tmp_path / "proxy_build"
    shim_dir.mkdir()
    for fname, content in files.items():
        (shim_dir / fname).write_text(content, encoding="utf-8")

    proxy_dll = shim_dir / "target_proxy.dll"
    build_proxy = _run_msvc_batch(
        shim_dir,
        [
            "lib /nologo /DEF:target_orig.def /MACHINE:X64 /OUT:target_proxy_imp.lib",
            "cl /nologo /std:c++latest /O2 /EHsc /W4 /WX /LD proxy_main.cpp "
            "target_proxy_imp.exp /Fe:target_proxy.dll",
        ],
    )
    assert build_proxy.returncode == 0, (
        f"Failed compiling target_proxy.dll:\n{build_proxy.stdout}\n{build_proxy.stderr}"
    )
    assert proxy_dll.exists()

    monkeypatch.setenv("DLLSHIM_TRACE_PATH", str(trace_log))
    loaded = ctypes.WinDLL(str(proxy_dll), use_last_error=True)
    try:
        add_fn = loaded.AddValues
        add_fn.argtypes = [ctypes.c_int64, ctypes.c_int64]
        add_fn.restype = ctypes.c_int64
        assert add_fn(40, 2) == 42

        ord5_fn = loaded[5]
        ord5_fn.argtypes = [ctypes.c_uint64]
        ord5_fn.restype = ctypes.c_uint64
        assert ord5_fn(0xFF00) == (0xFF00 ^ 0xA5A5)

        err_fn = loaded.SetErrorAndZero
        err_fn.argtypes = [ctypes.c_uint32]
        err_fn.restype = ctypes.c_uint64
        ctypes.set_last_error(0)
        assert err_fn(0x1234) == 0
        assert ctypes.get_last_error() == 0x1234

        shared_val = ctypes.c_int.in_dll(loaded, "g_SharedCounter").value
        assert shared_val == 1337
    finally:
        import _ctypes

        _ctypes.FreeLibrary(loaded._handle)

    assert trace_log.exists()
    records = [
        json.loads(line) for line in trace_log.read_text(encoding="utf-8").splitlines() if line
    ]
    assert len(records) == 3

    assert records[0]["ordinal"] == 2
    assert records[0]["func"] == "AddValues"
    assert records[0]["rcx"] == "0x28"
    assert records[0]["rdx"] == "0x2"
    assert records[0]["ret"] == "0x2a"

    assert records[1]["ordinal"] == 5
    assert records[1]["func"] == "#5"
    assert records[1]["rcx"] == "0xff00"
    assert records[1]["ret"] == hex(0xFF00 ^ 0xA5A5)

    assert records[2]["ordinal"] == 6
    assert records[2]["func"] == "SetErrorAndZero"
    assert records[2]["rcx"] == "0x1234"
    assert records[2]["ret"] == "0x0"


@pytest.mark.skipif(
    os.name != "nt", reason="Live MSVC CMake & GLOBALROOT System32 proxy require Windows"
)
def test_live_msvc_cmake_and_globalroot_version_trace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify generated CMakeLists.txt builds a valid DLL with ALL exports intact
    sample_dll = Path(__file__).resolve().parents[1] / "examples" / "samples" / "engine_api.dll"
    eng_spec = parse_pe_exports_file(sample_dll)
    eng_spec.config.mode = "trace"
    eng_files = generate_shim_project(eng_spec)
    cmake_dir = tmp_path / "cmake_engine"
    cmake_dir.mkdir()
    for fname, content in eng_files.items():
        (cmake_dir / fname).write_text(content, encoding="utf-8")

    cmake_check = _run_msvc_batch(cmake_dir, ["where cmake >nul 2>&1"])
    if cmake_check.returncode == 0:
        cmake_build = _run_msvc_batch(
            cmake_dir,
            [
                'cmake -S . -B build -G "NMake Makefiles"',
                "cmake --build build",
            ],
        )
        assert cmake_build.returncode == 0, (
            f"CMake build failed:\n{cmake_build.stdout}\n{cmake_build.stderr}"
        )
        built_dll = cmake_dir / "build" / "engine_api.dll"
        assert built_dll.exists()
        re_parsed = parse_pe_exports_file(built_dll)
        by_ord = {sym.ordinal: sym for sym in re_parsed.exports}
        assert set(by_ord.keys()) == {10, 11, 13, 14, 15}
        assert by_ord[11].name == "?CreateEngine@sim@@YAPEAXH@Z"
        assert by_ord[13].name is None
        assert by_ord[14].kind == ExportKind.FORWARDED
        assert by_ord[14].forward_target == "engine_api_orig.g_EngineVersion"
        assert by_ord[15].kind == ExportKind.FORWARDED
        assert by_ord[15].forward_target == "KERNEL32.Sleep"

    # 2. Live GLOBALROOT System32 version.dll proxy in trace mode
    sys_version = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "version.dll"
    if not sys_version.exists():
        pytest.skip("System32 version.dll not found")
    ver_spec = parse_pe_exports_file(sys_version)
    assert ver_spec.config.upstream_target.lower().startswith("\\\\.\\globalroot\\")
    ver_spec.config.mode = "trace"
    ver_trace = tmp_path / "ver_trace.jsonl"
    ver_spec.config.trace_log_path = str(ver_trace)
    ver_files = generate_shim_project(ver_spec)

    ver_dir = tmp_path / "ver_proxy"
    ver_dir.mkdir()
    for fname, content in ver_files.items():
        (ver_dir / fname).write_text(content, encoding="utf-8")
    def_name = next(name for name in ver_files if name.lower().endswith(".def"))

    build_ver = _run_msvc_batch(
        ver_dir,
        [
            f"lib /nologo /DEF:{def_name} /MACHINE:X64 /OUT:ver_exp.lib",
            "cl /nologo /std:c++latest /O2 /EHsc /W4 /WX /LD proxy_main.cpp "
            "ver_exp.exp /Fe:version_proxy.dll",
        ],
    )
    assert build_ver.returncode == 0, (
        f"Failed building System32 version proxy:\n{build_ver.stdout}\n{build_ver.stderr}"
    )

    monkeypatch.setenv("DLLSHIM_TRACE_PATH", str(ver_trace))
    loaded = ctypes.WinDLL(str(ver_dir / "version_proxy.dll"))
    try:
        fn = loaded.GetFileVersionInfoSizeW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        fn.restype = ctypes.c_uint32
        handle_out = ctypes.c_uint32(0)
        sz = fn(
            str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"),
            ctypes.byref(handle_out),
        )
        assert sz > 0
    finally:
        import _ctypes

        _ctypes.FreeLibrary(loaded._handle)

    ver_records = [
        json.loads(line) for line in ver_trace.read_text(encoding="utf-8").splitlines() if line
    ]
    assert len(ver_records) == 1
    assert ver_records[0]["func"] == "GetFileVersionInfoSizeW"
    assert int(ver_records[0]["ret"], 16) == sz


@pytest.mark.skipif(
    os.name != "nt", reason="Live MSVC GLOBALROOT forward-mode proxy requires Windows"
)
def test_live_msvc_globalroot_version_forward_mode(tmp_path: Path) -> None:
    sys_version = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "version.dll"
    if not sys_version.exists():
        pytest.skip("System32 version.dll not found")

    fwd_spec = parse_pe_exports_file(sys_version)
    assert fwd_spec.config.mode == "forward"
    assert fwd_spec.config.upstream_target.lower().startswith("\\\\.\\globalroot\\")

    fwd_files = generate_shim_project(fwd_spec)
    oracle_res = verify_shim_spec(fwd_spec, fwd_files)
    assert oracle_res.passed is True
    assert oracle_res.score == 100.0
    assert "__shim_wrap_" not in fwd_files["proxy_main.cpp"]

    def_name = next(name for name in fwd_files if name.lower().endswith(".def"))
    assert (
        "\\\\.\\globalroot\\systemroot\\system32\\version.getfileversioninfosizew"
        in fwd_files[def_name].lower()
    )

    fwd_dir = tmp_path / "ver_forward_proxy"
    fwd_dir.mkdir()
    for fname, content in fwd_files.items():
        (fwd_dir / fname).write_text(content, encoding="utf-8")

    build_fwd = _run_msvc_batch(
        fwd_dir,
        [
            f"lib /nologo /DEF:{def_name} /MACHINE:X64 /OUT:ver_fwd.lib",
            "cl /nologo /std:c++latest /O2 /EHsc /W4 /WX /utf-8 /LD proxy_main.cpp "
            "ver_fwd.exp /Fe:version_fwd_proxy.dll",
        ],
    )
    assert build_fwd.returncode == 0, (
        f"Failed building System32 version forward-mode proxy:\n"
        f"{build_fwd.stdout}\n{build_fwd.stderr}"
    )

    loaded = ctypes.WinDLL(str(fwd_dir / "version_fwd_proxy.dll"))
    try:
        fn = loaded.GetFileVersionInfoSizeW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
        fn.restype = ctypes.c_uint32
        handle_out = ctypes.c_uint32(0)
        sz = fn(
            str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"),
            ctypes.byref(handle_out),
        )
        assert sz > 0
    finally:
        import _ctypes

        _ctypes.FreeLibrary(loaded._handle)


@pytest.mark.skipif(os.name == "nt", reason="Ubuntu/POSIX C++20 syntax-only check")
def test_linux_gxx_cpp20_syntax_only(tmp_path: Path) -> None:
    gxx = shutil.which("g++")
    if gxx is None:
        pytest.skip("g++ not installed")

    dll_bytes = build_synthetic_dll(dll_name="linux_check.dll", ordinal_base=1)
    dll_path = tmp_path / "linux_check.dll"
    dll_path.write_bytes(dll_bytes)
    spec = parse_pe_exports_file(dll_path)
    spec.config.mode = "trace"
    files = generate_shim_project(spec)
    for fname, content in files.items():
        (tmp_path / fname).write_text(content, encoding="utf-8")

    proc = subprocess.run(
        [gxx, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-fsyntax-only", "proxy_main.cpp"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"g++ syntax check failed:\n{proc.stderr}"


def test_cli_all_five_subcommands_and_error_exit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    dll_bytes = build_synthetic_dll(
        dll_name="demo_cli.dll",
        ordinal_base=5,
        exports=[
            SyntheticExport(ordinal=5, name="ComputeHash", kind=ExportKind.CODE),
            SyntheticExport(ordinal=7, name=None, kind=ExportKind.CODE),
            SyntheticExport(ordinal=8, name="g_CliData", kind=ExportKind.DATA, data_value=11),
            SyntheticExport(
                ordinal=9,
                name="HeapFwd",
                kind=ExportKind.FORWARDED,
                forward_target="NTDLL.RtlAllocHeap",
            ),
        ],
    )
    dll_path = tmp_path / "demo_cli.dll"
    dll_path.write_bytes(dll_bytes)

    # 1. exports
    assert cli_main(["exports", str(dll_path)]) == 0
    out_exports = capsys.readouterr().out
    assert "ComputeHash" in out_exports
    assert "<NONAME>" in out_exports

    assert cli_main(["exports", str(dll_path), "--json"]) == 0
    json_payload = json.loads(capsys.readouterr().out)
    assert json_payload["dll_name"] == "demo_cli.dll"

    # 2. init-spec
    spec_path = tmp_path / "demo_spec.json"
    assert (
        cli_main(
            [
                "init-spec",
                str(dll_path),
                "--mode",
                "trace",
                "--upstream",
                "demo_cli_orig.dll",
                "-o",
                str(spec_path),
            ]
        )
        == 0
    )
    assert spec_path.exists()
    capsys.readouterr()

    # 3. verify
    assert cli_main(["verify", str(spec_path)]) == 0
    assert "Oracle PASS" in capsys.readouterr().out

    # 4. generate
    out_dir = tmp_path / "generated_shim"
    assert cli_main(["generate", str(spec_path), "-o", str(out_dir)]) == 0
    assert (out_dir / "proxy_shim.hpp").exists()
    assert (out_dir / "proxy_main.cpp").exists()
    assert (out_dir / "demo_cli.def").exists()
    assert (out_dir / "CMakeLists.txt").exists()
    capsys.readouterr()

    # 5. inspect
    report_path = tmp_path / "report.html"
    assert cli_main(["inspect", str(spec_path), "-o", str(report_path)]) == 0
    html_out = report_path.read_text(encoding="utf-8")
    assert "TRACED" in html_out
    assert "DATA_FORWARD" in html_out
    assert "CHAIN_FORWARD" in html_out
    capsys.readouterr()

    # Error paths -> stderr + exit 1 (missing file & binary/non-UTF-8 .json without traceback)
    assert cli_main(["exports", str(tmp_path / "does_not_exist.dll")]) == 1
    err_msg = capsys.readouterr().err
    assert "dllshim error" in err_msg

    bad_json = tmp_path / "binary_garbage.json"
    bad_json.write_bytes(b"\xff\xfe\x00\x80invalid_utf8")
    for subcmd in ("verify", "generate", "inspect"):
        assert cli_main([subcmd, str(bad_json)]) == 1
        err_bin = capsys.readouterr().err
        assert "dllshim error" in err_bin
        assert "Invalid UTF-8" in err_bin

    # Subprocess smoke test via python -m dllshim.cli
    proc = subprocess.run(
        [sys.executable, "-m", "dllshim.cli", "verify", str(dll_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "Oracle PASS" in proc.stdout
