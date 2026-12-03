from __future__ import annotations

import html
import json

from dllshim.codegen_cpp import generate_shim_project, is_symbol_traced, normalize_forward_module
from dllshim.errors import DllShimError
from dllshim.models import ExportKind, ExportSymbol, ShimSpec, sanitize_display_text
from dllshim.oracle import OracleResult, verify_shim_spec
from dllshim.pe_exports import demangle_hint


def _esc(value: object) -> str:
    # HTML-escape for markup safety and strip raw control characters so the
    # report file itself cannot smuggle terminal escapes when cat'ed/grep'ed.
    return html.escape(sanitize_display_text(str(value), preserve_whitespace=True), quote=True)


def _routing_badge_and_target(spec: ShimSpec, sym: ExportSymbol) -> tuple[str, str, str]:
    """Return (badge_label, css_class, route_target)."""
    if sym.kind == ExportKind.FORWARDED:
        return ("CHAIN_FORWARD", "badge-chain", sym.forward_target or "")
    if sym.kind == ExportKind.DATA:
        try:
            fwd_mod = normalize_forward_module(spec.config.upstream_target)
        except DllShimError:
            fwd_mod = spec.config.upstream_target.strip() or "<invalid>"
        tgt = f"{fwd_mod}.{sym.name}" if sym.name is not None else f"{fwd_mod}.#{sym.ordinal}"
        return ("DATA_FORWARD", "badge-data", f"{tgt} [DATA]")
    if is_symbol_traced(spec, sym):
        return ("TRACED", "badge-traced", f"__shim_wrap_{sym.ordinal}")
    try:
        fwd_mod = normalize_forward_module(spec.config.upstream_target)
    except DllShimError:
        fwd_mod = spec.config.upstream_target.strip() or "<invalid>"
    tgt = f"{fwd_mod}.{sym.name}" if sym.name is not None else f"{fwd_mod}.#{sym.ordinal}"
    return ("OS_FORWARD", "badge-forward", tgt)


def _build_trace_preview(spec: ShimSpec) -> str:
    traced = [
        sym for sym in sorted(spec.exports, key=lambda s: s.ordinal) if is_symbol_traced(spec, sym)
    ]
    if not traced:
        return (
            "// No exports are routed to active C++20 tracing in current configuration.\n"
            "// Switch config.mode to 'trace' on an x64 target to emit Win64 JSONL call records."
        )
    lines: list[str] = []
    for seq, sym in enumerate(traced[:8], start=1):
        record = {
            "seq": seq,
            "tid": 4096,
            "ordinal": sym.ordinal,
            "func": sym.name if sym.name is not None else f"#{sym.ordinal}",
            "rcx": "0x28",
            "rdx": "0x2",
            "r8": "0x0",
            "r9": "0x0",
            "ret": "0x2a",
        }
        lines.append(json.dumps(record))
    if len(traced) > 8:
        lines.append(f"// ... ({len(traced) - 8} more traced export(s))")
    return "\n".join(lines)


def render_html_report(
    spec: ShimSpec,
    generated_files: dict[str, str] | None = None,
    oracle_result: OracleResult | None = None,
) -> str:
    """Render a standalone dark-mode HTML5 Export Routing Matrix & API Trace Preview."""
    if generated_files is not None:
        files = generated_files
    else:
        try:
            files = generate_shim_project(spec)
        except DllShimError:
            files = {}
    oracle = oracle_result if oracle_result is not None else verify_shim_spec(spec, files)

    total_exports = len(spec.exports)
    traced_count = sum(1 for sym in spec.exports if is_symbol_traced(spec, sym))
    data_count = sum(1 for sym in spec.exports if sym.kind == ExportKind.DATA)
    fwd_count = sum(1 for sym in spec.exports if sym.kind == ExportKind.FORWARDED)
    noname_count = sum(1 for sym in spec.exports if sym.name is None)
    alias_count = sum(len(sym.aliases) for sym in spec.exports)

    rows_html: list[str] = []
    for sym in sorted(spec.exports, key=lambda s: s.ordinal):
        badge_label, badge_cls, route_target = _routing_badge_and_target(spec, sym)
        if sym.name is None:
            name_cell = '<span class="muted"><em>&lt;NONAME&gt;</em></span>'
        else:
            hint = demangle_hint(sym.name)
            hint_html = f'<div class="hint">{_esc(hint)}</div>' if hint else ""
            alias_html = (
                f'<div class="hint">aka {_esc(", ".join(sym.aliases))}</div>' if sym.aliases else ""
            )
            name_cell = f'<code class="sym-name">{_esc(sym.name)}</code>{hint_html}{alias_html}'

        rows_html.append(
            "<tr>"
            f'<td class="mono">@{sym.ordinal}</td>'
            f"<td>{name_cell}</td>"
            f'<td><span class="kind-pill">{_esc(sym.kind.value.upper())}</span></td>'
            f'<td class="mono">{_esc(sym.section_name or "-")}</td>'
            f'<td class="mono">0x{sym.rva:08X}</td>'
            f'<td><span class="badge {badge_cls}">{_esc(badge_label)}</span></td>'
            f'<td class="mono wrap-cell">{_esc(route_target)}</td>'
            "</tr>"
        )

    tab_buttons: list[str] = []
    tab_panels: list[str] = []
    ordered_filenames = sorted(
        files.keys(),
        key=lambda fn: (0 if fn.endswith(".def") else 1 if fn.endswith(".cpp") else 2, fn),
    )
    for idx, fname in enumerate(ordered_filenames):
        active_cls = " active" if idx == 0 else ""
        tab_buttons.append(
            f'<button type="button" class="tab-btn{active_cls}" '
            f'data-tab-idx="{idx}">{_esc(fname)}</button>'
        )
        tab_panels.append(
            f'<pre class="code-panel{active_cls}" data-panel-idx="{idx}">'
            f"<code>{_esc(files[fname])}</code></pre>"
        )

    oracle_status_cls = "status-pass" if oracle.passed else "status-fail"
    oracle_status_txt = f"ORACLE PASS ({oracle.score:.1f}/100)" if oracle.passed else "ORACLE FAIL"
    gates_html = "".join(
        f'<div class="gate-card">'
        f'<div class="gate-title"><span class="{"ok" if g.passed else "err"}">'
        f"{'PASS' if g.passed else 'FAIL'}</span> {_esc(g.name)}</div>"
        f'<ul class="gate-list">'
        + "".join(f"<li>{_esc(d)}</li>" for d in g.details)
        + "</ul></div>"
        for g in (oracle.gate1, oracle.gate2, oracle.gate3)
    )

    trace_preview = _build_trace_preview(spec)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dllshim Inspector — {_esc(spec.dll_name)}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #0f172a;
    --surface: #1e293b;
    --surface-2: #0b1220;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --green: #22c55e;
    --amber: #f59e0b;
    --purple: #a855f7;
    --red: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1320px; margin: 0 auto; }}
  .header {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding: 20px 24px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 20px;
  }}
  .title {{ font-size: 1.4rem; font-weight: 700; margin: 0; }}
  .subtitle {{ color: var(--muted); font-size: 0.9rem; margin-top: 4px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; }}
  .status-pill {{
    padding: 6px 14px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 0.85rem;
    letter-spacing: 0.03em;
  }}
  .status-pass {{ background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }}
  .status-fail {{ background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}
  .stat-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }}
  .stat-label {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }}
  .stat-val {{ font-size: 1.4rem; font-weight: 700; margin-top: 4px; }}
  .section {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 20px;
  }}
  .section h2 {{ margin: 0 0 12px 0; font-size: 1.05rem; }}
  .gates-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: 12px;
  }}
  .gate-card {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }}
  .gate-title {{ font-weight: 600; font-size: 0.92rem; margin-bottom: 6px; }}
  .gate-list {{ margin: 0; padding-left: 18px; color: var(--muted); font-size: 0.84rem; }}
  .ok {{ color: #4ade80; font-weight: 700; margin-right: 6px; }}
  .err {{ color: #f87171; font-weight: 700; margin-right: 6px; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{
    text-align: left;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  th {{ color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  .sym-name {{ color: #f8fafc; word-break: break-all; }}
  .hint {{ color: var(--accent); font-size: 0.78rem; margin-top: 2px; }}
  .muted {{ color: var(--muted); }}
  .wrap-cell {{ word-break: break-all; max-width: 420px; }}
  .kind-pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    background: #0f172a;
    border: 1px solid var(--border);
    font-size: 0.75rem;
    font-weight: 600;
  }}
  .badge {{
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 700;
    letter-spacing: 0.04em;
  }}
  .badge-traced {{ background: rgba(34, 197, 94, 0.16); color: #4ade80; border: 1px solid rgba(34, 197, 94, 0.4); }}
  .badge-forward {{ background: rgba(56, 189, 248, 0.16); color: #38bdf8; border: 1px solid rgba(56, 189, 248, 0.4); }}
  .badge-data {{ background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }}
  .badge-chain {{ background: rgba(168, 85, 247, 0.16); color: #c084fc; border: 1px solid rgba(168, 85, 247, 0.4); }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; }}
  .tab-btn {{
    background: var(--surface-2);
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 12px;
    cursor: pointer;
    font-family: ui-monospace, monospace;
    font-size: 0.84rem;
  }}
  .tab-btn.active {{
    color: var(--text);
    border-color: var(--accent);
    background: rgba(56, 189, 248, 0.12);
  }}
  .code-panel {{
    display: none;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    overflow-x: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.83rem;
    line-height: 1.45;
    margin: 0;
  }}
  .code-panel.active {{ display: block; }}
  .trace-box {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    overflow-x: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.83rem;
    margin: 0;
  }}
</style>
</head>
<body>
<div class="container">
  <header class="header">
    <div>
      <h1 class="title">dllshim Export Surface &amp; Proxy Routing Inspector</h1>
      <div class="subtitle">
        Target: <span class="mono">{_esc(spec.dll_name)}</span> &bull;
        Arch: <span class="mono">{_esc(spec.arch)}</span> &bull;
        Mode: <span class="mono">{_esc(spec.config.mode)}</span> &bull;
        OrdinalBase: <span class="mono">{spec.ordinal_base}</span> &bull;
        Upstream: <span class="mono">{_esc(spec.config.upstream_target)}</span>
      </div>
    </div>
    <div class="status-pill {oracle_status_cls}">{_esc(oracle_status_txt)}</div>
  </header>

  <section class="stats">
    <div class="stat-card"><div class="stat-label">Total Exports</div><div class="stat-val">{total_exports}</div></div>
    <div class="stat-card"><div class="stat-label">Traced (Win64 C++20)</div><div class="stat-val">{traced_count}</div></div>
    <div class="stat-card"><div class="stat-label">DATA Protected</div><div class="stat-val">{data_count}</div></div>
    <div class="stat-card"><div class="stat-label">Chained Forwarders</div><div class="stat-val">{fwd_count}</div></div>
    <div class="stat-card"><div class="stat-label">NONAME Ordinals</div><div class="stat-val">{noname_count}</div></div>
    <div class="stat-card"><div class="stat-label">Alias Names</div><div class="stat-val">{alias_count}</div></div>
  </section>

  <section class="section">
    <h2>3-Gate Fidelity &amp; Loop-Safety Oracle</h2>
    <div class="gates-grid">{gates_html}</div>
  </section>

  <section class="section">
    <h2>Export Routing Matrix</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Ordinal</th>
            <th>Export Symbol</th>
            <th>Kind</th>
            <th>Section</th>
            <th>RVA</th>
            <th>Route</th>
            <th>Target / Wrapper</th>
          </tr>
        </thead>
        <tbody>
          {"".join(rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <section class="section">
    <h2>Live JSONL API Trace Preview (<span class="mono">{_esc(spec.config.trace_log_path)}</span>)</h2>
    <pre class="trace-box"><code>{_esc(trace_preview)}</code></pre>
  </section>

  <section class="section">
    <h2>Generated Proxy Artifacts (.def / C++20 / CMake)</h2>
    <div class="tabs">{"".join(tab_buttons)}</div>
    {"".join(tab_panels)}
  </section>
</div>
<script>
document.addEventListener("click", function (ev) {{
  var btn = ev.target.closest(".tab-btn");
  if (!btn) return;
  var idx = btn.getAttribute("data-tab-idx");
  document.querySelectorAll(".tab-btn").forEach(function (b) {{
    b.classList.toggle("active", b.getAttribute("data-tab-idx") === idx);
  }});
  document.querySelectorAll(".code-panel").forEach(function (p) {{
    p.classList.toggle("active", p.getAttribute("data-panel-idx") === idx);
  }});
}});
</script>
</body>
</html>
"""
