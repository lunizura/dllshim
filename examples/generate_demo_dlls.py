from __future__ import annotations

from pathlib import Path

from dllshim.models import ExportKind
from dllshim.synthetic_pe import SyntheticExport, build_synthetic_dll


def main() -> None:
    samples_dir = Path(__file__).resolve().parent / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)

    version_mock = build_synthetic_dll(
        dll_name="version.dll",
        ordinal_base=1,
        exports=[
            SyntheticExport(ordinal=1, name="GetFileVersionInfoSizeW", kind=ExportKind.CODE),
            SyntheticExport(ordinal=2, name="GetFileVersionInfoW", kind=ExportKind.CODE),
            SyntheticExport(ordinal=3, name="VerQueryValueW", kind=ExportKind.CODE),
            SyntheticExport(ordinal=5, name=None, kind=ExportKind.CODE),
            SyntheticExport(
                ordinal=6,
                name="g_VersionApiState",
                kind=ExportKind.DATA,
                data_value=0x00010002,
            ),
            SyntheticExport(
                ordinal=7,
                name="VerAllocProxy",
                kind=ExportKind.FORWARDED,
                forward_target="NTDLL.RtlAllocHeap",
            ),
        ],
    )
    (samples_dir / "version_mock.dll").write_bytes(version_mock)

    engine_api = build_synthetic_dll(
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
            SyntheticExport(
                ordinal=14,
                name="g_EngineVersion",
                kind=ExportKind.DATA,
                data_value=0x00020001,
            ),
            SyntheticExport(
                ordinal=15,
                name="SleepForward",
                kind=ExportKind.FORWARDED,
                forward_target="KERNEL32.Sleep",
            ),
        ],
    )
    (samples_dir / "engine_api.dll").write_bytes(engine_api)
    print(f"Generated demo DLLs in {samples_dir}")


if __name__ == "__main__":
    main()
