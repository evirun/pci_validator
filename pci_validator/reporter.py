"""
pci_validator/reporter.py
=========================
Output layer. Produces:
  - A Rich terminal summary (falls back to plain text if Rich is absent)
  - A self-contained HTML audit report for QSA submission

Privacy note: if redact_ips=True was passed to the validator, CIDR strings
will already be redacted before they reach this layer. No additional
redaction is applied here — the validator is the single source of truth
for privacy-sensitive data handling.
"""
from __future__ import annotations

import datetime
import html as _html
from pathlib import Path

from .validator import (
    ValidationResult, Violation,
    Severity, ViolationStatus,
)

try:
    from rich.console import Console
    from rich.table   import Table
    from rich         import box
    from rich.panel   import Panel
    from rich.text    import Text
    _HAS_RICH = True
except ImportError:
    _HAS_RICH = False


# ---------------------------------------------------------------------------
# CLI (Rich) reporter
# ---------------------------------------------------------------------------

_SEV_STYLE = {
    Severity.HIGH:   "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW:    "bold cyan",
}
_STA_STYLE = {
    ViolationStatus.NON_COMPLIANT: "red",
    ViolationStatus.NEEDS_REVIEW:  "magenta",
    ViolationStatus.ACCEPTED_RISK: "yellow",
}


def print_cli_report(result: ValidationResult) -> None:
    if not _HAS_RICH:
        _print_plain(result)
        return

    c  = Console()
    ok = result.high_count == 0

    score_label = (
        "[green](audit-ready)[/]"
        if result.segmentation_score >= 80
        else "[yellow](remediation required)[/]"
        if result.segmentation_score >= 50
        else "[red](critical — at risk of full scope expansion)[/]"
    )

    c.print(Panel(
        (
            f"{'[bold green]CDE IS PROPERLY SEGMENTED[/]' if ok else '[bold red]SEGMENTATION VIOLATIONS DETECTED[/]'}\n\n"
            f"Segmentation score   [bold]{result.segmentation_score}/100[/]  {score_label}\n"
            f"Services analysed    {result.total_services}  "
            f"(CDE: {result.cde_services} · non-CDE: {result.total_services - result.cde_services})\n\n"
            f"[bold red]HIGH[/] {result.high_count}   "
            f"[bold yellow]MEDIUM[/] {result.medium_count}   "
            f"[bold cyan]LOW[/] {result.low_count}   "
            f"[magenta]NEEDS REVIEW[/] {result.needs_review_count}   "
            f"[yellow]ACCEPTED RISK[/] {result.accepted_risk_count}"
        ),
        title="[bold]PCI DSS v4.0 Req 1 — Segmentation Validation Report[/]",
        border_style="red" if not ok else "green",
    ))

    # Violations table
    vt = Table(box=box.SIMPLE_HEAVY, show_lines=True, title="Violations")
    for col, w in [
        ("ID", 10), ("Rule", 8), ("Severity", 9), ("Status", 14),
        ("Source", 28), ("Destination", 28), ("Port", 6),
        ("PCI DSS v4.0", 40), ("Remediation", 52),
    ]:
        vt.add_column(col, width=w)

    def _sort_key(v: Violation) -> tuple:
        sev_order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
        sta_order = {
            ViolationStatus.NON_COMPLIANT: 0,
            ViolationStatus.NEEDS_REVIEW:  1,
            ViolationStatus.ACCEPTED_RISK: 2,
        }
        return (sev_order.get(v.severity, 9), sta_order.get(v.status, 9))

    for v in sorted(result.violations, key=_sort_key):
        path_note = (
            f"\n[dim]via: {' → '.join(v.access_path)}[/]"
            if v.access_path and v.rule_code == "RULE-G"
            else ""
        )
        vt.add_row(
            v.violation_id,
            f"[dim]{v.rule_code}[/]",
            Text(v.severity.value, style=_SEV_STYLE.get(v.severity, "")),
            Text(v.status.value,   style=_STA_STYLE.get(v.status, "")),
            f"{v.source_service}\n[dim]({v.source_env})[/]",
            f"{v.destination_service}\n[dim]({v.destination_env})[/]{path_note}",
            str(v.port) if v.port else "—",
            v.pci_req,
            v.remediation,
        )
    c.print(vt)

    # Service compliance table
    st = Table(box=box.SIMPLE, title="Service Compliance Status")
    for col, w in [
        ("Service", 32), ("Env", 10), ("Tier", 14),
        ("Tags", 26), ("Isolated?", 12), ("Open violations", 26),
    ]:
        st.add_column(col, width=w)
    for _, sc in sorted(result.service_compliance.items(),
                        key=lambda x: (x[1].environment != "CDE", x[0])):
        st.add_row(
            sc.service, sc.environment, sc.tier,
            ", ".join(sc.tags) or "—",
            Text("YES", style="green") if sc.is_isolated else Text("NO", style="bold red"),
            ", ".join(sc.violation_ids) or "—",
        )
    c.print(st)

    c.print("\n[bold]Recommendations[/]")
    for i, rec in enumerate(result.recommendations, 1):
        c.print(f"  [dim]{i}.[/] {rec}\n")


def _print_plain(r: ValidationResult) -> None:
    print(
        f"Score: {r.segmentation_score}/100  HIGH:{r.high_count}  "
        f"MEDIUM:{r.medium_count}  NEEDS_REVIEW:{r.needs_review_count}  "
        f"ACCEPTED:{r.accepted_risk_count}"
    )
    for v in r.violations:
        path = f" via {' → '.join(v.access_path)}" if v.access_path else ""
        print(f"[{v.severity.value}] {v.violation_id} ({v.rule_code}): "
              f"{v.source_service} → {v.destination_service}{path}  port={v.port}")
        print(f"  {v.description}")
        print(f"  FIX: {v.remediation}\n")
    print("Recommendations:")
    for i, rec in enumerate(r.recommendations, 1):
        print(f"  {i}. {rec}\n")


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

def generate_html_report(
    result: ValidationResult,
    output_path: str = "report.html",
) -> str:
    now         = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")
    score       = result.segmentation_score
    ok          = result.high_count == 0
    score_color = "#16a34a" if score >= 80 else ("#d97706" if score >= 50 else "#dc2626")
    status_col  = "#16a34a" if ok else "#dc2626"
    status_txt  = "CDE IS PROPERLY SEGMENTED" if ok else "SEGMENTATION VIOLATIONS DETECTED"

    e = _html.escape  # alias

    def sev_badge(s: Severity) -> str:
        cls = {"HIGH": "sev-h", "MEDIUM": "sev-m", "LOW": "sev-l"}.get(s.value, "")
        return f'<span class="badge {cls}">{e(s.value)}</span>'

    def sta_badge(s: ViolationStatus, jtf: str | None) -> str:
        cls = {
            ViolationStatus.NON_COMPLIANT: "sta-nc",
            ViolationStatus.NEEDS_REVIEW:  "sta-nr",
            ViolationStatus.ACCEPTED_RISK: "sta-ar",
        }.get(s, "")
        b = f'<span class="badge {cls}">{e(s.value)}</span>'
        if jtf:
            b += f'&nbsp;<span class="badge sta-jtf">↳&nbsp;{e(jtf)}</span>'
        return b

    def _sort_key(v: Violation) -> tuple:
        sev_order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
        sta_order = {
            ViolationStatus.NON_COMPLIANT: 0,
            ViolationStatus.NEEDS_REVIEW:  1,
            ViolationStatus.ACCEPTED_RISK: 2,
        }
        return (sev_order.get(v.severity, 9), sta_order.get(v.status, 9))

    viol_rows = "".join(
        f"""<tr class="{'row-nc' if v.status == ViolationStatus.NON_COMPLIANT else ('row-nr' if v.status == ViolationStatus.NEEDS_REVIEW else 'row-ar')}">
          <td><code>{e(v.violation_id)}</code></td>
          <td><code class="rule-code">{e(v.rule_code)}</code></td>
          <td>{sev_badge(v.severity)}</td>
          <td>{sta_badge(v.status, v.justification_id)}</td>
          <td><strong>{e(v.source_service)}</strong><br><small class="env-label">{e(v.source_env)}</small></td>
          <td><strong>{e(v.destination_service)}</strong><br>
              <small class="env-label">{e(v.destination_env)}</small>
              {('<br><small class="path-label">via: ' + e(' → '.join(v.access_path)) + '</small>') if v.access_path and v.rule_code == 'RULE-G' else ''}
          </td>
          <td class="mono">{e(str(v.port)) if v.port else '—'}</td>
          <td><small>{e(v.pci_req)}</small></td>
          <td><small>{e(v.iso27001_ref)}</small></td>
          <td class="desc-col">{e(v.description)}</td>
          <td class="fix-col">{e(v.remediation)}</td>
        </tr>"""
        for v in sorted(result.violations, key=_sort_key)
    )

    svc_rows = "".join(
        f"""<tr>
          <td>{e(sc.service)}</td>
          <td><span class="badge {'env-cde' if sc.environment == 'CDE' else 'env-nc'}">{e(sc.environment)}</span></td>
          <td><span class="badge tier-badge">{e(sc.tier)}</span></td>
          <td>{' '.join(f'<span class="badge tag-badge">{e(t)}</span>' for t in sc.tags) or '—'}</td>
          <td><span class="badge {'sta-ok' if sc.is_isolated else 'sta-nc'}">
            {'ISOLATED' if sc.is_isolated else 'NOT ISOLATED'}</span></td>
          <td class="mono"><small>{e(', '.join(sc.violation_ids)) if sc.violation_ids else '—'}</small></td>
        </tr>"""
        for _, sc in sorted(
            result.service_compliance.items(),
            key=lambda x: (x[1].environment != "CDE", x[0]),
        )
    )

    rec_items = "".join(
        f'<li class="rec-item">{e(rec)}</li>' for rec in result.recommendations
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PCI DSS Segmentation Report </title>
<style>
  :root {{
    --bg:#f9fafb; --surface:#fff; --border:#e5e7eb;
    --text:#111827; --muted:#6b7280; --code:#374151;
    --red:#dc2626;    --red-bg:#fee2e2;    --red-text:#991b1b;
    --amber:#d97706;  --amber-bg:#fef3c7;  --amber-text:#92400e;
    --green:#16a34a;  --green-bg:#d1fae5;  --green-text:#065f46;
    --blue:#2563eb;   --blue-bg:#dbeafe;   --blue-text:#1e40af;
    --purple:#7c3aed; --purple-bg:#ede9fe; --purple-text:#4c1d95;
    --pink-bg:#fdf2f8; --pink-text:#831843;
    --gray-bg:#f3f4f6; --gray-text:#374151;
    --radius:10px; --radius-sm:6px;
  }}
  *, *::before, *::after {{ box-sizing:border-box; margin:0; padding:0 }}
  body {{
    font-family: system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
    background:var(--bg); color:var(--text);
    padding:2rem 3rem; line-height:1.55; font-size:14px;
  }}
  h1 {{ font-size:1.4rem; font-weight:700; margin-bottom:.2rem }}
  h2 {{
    font-size:.73rem; font-weight:600; letter-spacing:.06em;
    text-transform:uppercase; color:var(--muted);
    margin:2.5rem 0 .8rem; border-bottom:1px solid var(--border); padding-bottom:.4rem;
  }}
  .meta {{ font-size:.8rem; color:var(--muted); margin-bottom:1.75rem }}
  .banner {{
    border-left:4px solid {status_col}; background:var(--surface);
    border-radius:0 var(--radius) var(--radius) 0;
    padding:.85rem 1.25rem; font-weight:700;
    color:{status_col}; font-size:1.05rem; margin-bottom:1.75rem;
  }}
  .cards {{
    display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr));
    gap:10px; margin-bottom:2.5rem;
  }}
  .card {{
    background:var(--surface); border:1px solid var(--border);
    border-radius:var(--radius); padding:.85rem 1rem;
  }}
  .card .lbl {{ font-size:.72rem; color:var(--muted); margin-bottom:.2rem }}
  .card .val {{ font-size:1.55rem; font-weight:700; line-height:1.2 }}
  .tbl-wrap {{ overflow-x:auto; margin-bottom:1.5rem }}
  table {{
    width:100%; border-collapse:collapse; background:var(--surface);
    border:1px solid var(--border); border-radius:var(--radius);
    overflow:hidden; font-size:.78rem;
  }}
  th {{
    background:#f3f4f6; padding:9px 11px; text-align:left;
    font-weight:600; font-size:.7rem; color:var(--muted);
    border-bottom:1px solid var(--border); white-space:nowrap;
  }}
  td {{ padding:8px 11px; border-bottom:1px solid var(--border); vertical-align:top }}
  tr:last-child td {{ border-bottom:none }}
  tr.row-nc:hover {{ background:#fff8f8 }}
  tr.row-nr:hover {{ background:#fdf4ff }}
  tr.row-ar:hover {{ background:#fffdf0 }}
  .desc-col {{ max-width:280px; color:var(--code) }}
  .fix-col  {{ max-width:260px; color:var(--blue) }}
  .path-label {{ color:var(--purple); font-style:italic }}
  .badge {{
    display:inline-block; font-size:.67rem; font-weight:600;
    padding:2px 7px; border-radius:999px; white-space:nowrap;
  }}
  .sev-h   {{ background:var(--red-bg);    color:var(--red-text) }}
  .sev-m   {{ background:var(--amber-bg);  color:var(--amber-text) }}
  .sev-l   {{ background:var(--blue-bg);   color:var(--blue-text) }}
  .sta-nc  {{ background:var(--red-bg);    color:var(--red-text) }}
  .sta-nr  {{ background:var(--pink-bg);   color:var(--pink-text) }}
  .sta-ar  {{ background:var(--amber-bg);  color:var(--amber-text) }}
  .sta-ok  {{ background:var(--green-bg);  color:var(--green-text) }}
  .sta-jtf {{ background:var(--gray-bg);   color:var(--gray-text) }}
  .env-cde {{ background:var(--purple-bg); color:var(--purple-text) }}
  .env-nc  {{ background:var(--gray-bg);   color:var(--gray-text) }}
  .tier-badge {{ background:var(--blue-bg); color:var(--blue-text) }}
  .tag-badge  {{ background:var(--gray-bg); color:var(--gray-text) }}
  .rule-code {{ color:var(--muted); font-size:.72rem }}
  .env-label {{ color:var(--muted); font-size:.72rem }}
  .mono {{ font-family:"SFMono-Regular",Consolas,monospace; font-size:.75rem }}
  .rec-list {{
    background:var(--surface); border:1px solid var(--border);
    border-radius:var(--radius); padding:1rem 1.25rem;
    list-style:none; counter-reset:rec;
  }}
  .rec-item {{
    counter-increment:rec; padding:.65rem 0 .65rem 2rem;
    border-bottom:1px solid var(--border); position:relative;
    font-size:.82rem; line-height:1.6; color:var(--code);
  }}
  .rec-item:last-child {{ border-bottom:none }}
  .rec-item::before {{
    content:counter(rec); position:absolute; left:0; top:.65rem;
    font-size:.68rem; font-weight:700; color:var(--muted);
    background:var(--gray-bg); border-radius:50%;
    width:18px; height:18px; display:flex;
    align-items:center; justify-content:center;
  }}
  .method {{
    background:var(--surface); border:1px solid var(--border);
    border-radius:var(--radius); padding:1rem 1.25rem;
    font-size:.78rem; color:var(--muted); line-height:1.7;
  }}
  .method p {{ margin-bottom:.5rem }}
  .method p:last-child {{ margin-bottom:0 }}
  code {{ font-family:"SFMono-Regular",Consolas,monospace }}
  @media print {{ body {{ padding:.75rem }} }}
</style>
</head>
<body>

<h1>PCI DSS Segmentation Validation Report</h1>
<p class="meta">
  Organization: test &nbsp;·&nbsp;
  Standard: PCI DSS v4.0 Requirement 1 + ISO 27001 Annex A.13 &nbsp;·&nbsp;
  Generated: {now}
</p>

<div class="banner">{status_txt}</div>

<div class="cards">
  <div class="card">
    <div class="lbl">Segmentation score</div>
    <div class="val" style="color:{score_color}">{score}<span style="font-size:1rem;color:var(--muted)">/100</span></div>
  </div>
  <div class="card">
    <div class="lbl">HIGH violations</div>
    <div class="val" style="color:{('#dc2626' if result.high_count > 0 else '#16a34a')}">{result.high_count}</div>
  </div>
  <div class="card">
    <div class="lbl">MEDIUM violations</div>
    <div class="val" style="color:{('#d97706' if result.medium_count > 0 else '#16a34a')}">{result.medium_count}</div>
  </div>
  <div class="card">
    <div class="lbl">Needs review</div>
    <div class="val" style="color:#7c3aed">{result.needs_review_count}</div>
  </div>
  <div class="card">
    <div class="lbl">Accepted risk</div>
    <div class="val" style="color:#d97706">{result.accepted_risk_count}</div>
  </div>
  <div class="card">
    <div class="lbl">CDE services</div>
    <div class="val">{result.cde_services}</div>
  </div>
  <div class="card">
    <div class="lbl">Total services</div>
    <div class="val">{result.total_services}</div>
  </div>
</div>

<h2>Violations Detail</h2>
<div class="tbl-wrap">
<table>
  <thead><tr>
    <th>ID</th><th>Rule</th><th>Severity</th><th>Status</th>
    <th>Source</th><th>Destination</th><th>Port</th>
    <th>PCI DSS v4.0</th><th>ISO 27001</th>
    <th>Description</th><th>Remediation</th>
  </tr></thead>
  <tbody>{viol_rows}</tbody>
</table>
</div>

<h2>Service Compliance Status</h2>
<div class="tbl-wrap">
<table>
  <thead><tr>
    <th>Service</th><th>Environment</th><th>Tier</th>
    <th>Tags</th><th>Isolated?</th><th>Open violations</th>
  </tr></thead>
  <tbody>{svc_rows}</tbody>
</table>
</div>

<h2>Recommendations</h2>
<ol class="rec-list">{rec_items}</ol>

<h2>Methodology &amp; Assumptions</h2>
<div class="method">
  <p><strong>Tool scope:</strong> Static configuration analysis of AWS Security Group rules.
  The tool evaluates what rules <em>allow</em>, not observed traffic.
  This matches how QSAs assess Requirement 1.</p>
  <p><strong>Detection rules:</strong>
  RULE-A (admin port + broad CDE source) ·
  RULE-B (non-CDE direct DB access to CDE) ·
  RULE-C (CDE broad inbound — needs review) ·
  RULE-D (undocumented cross-boundary) ·
  RULE-E (CDE outbound sensitive + broad CIDR) ·
  RULE-F (CDE outbound sensitive to non-CDE) ·
  RULE-G (indirect/transitive access path — BFS).</p>
  <p><strong>Violation statuses:</strong>
  NON_COMPLIANT — clear violation, no justification possible ·
  NEEDS_REVIEW — ambiguous; human judgment required ·
  ACCEPTED_RISK — documented justification on file.</p>
  <p><strong>Scoring:</strong> Starts at 100.
  HIGH+NON_COMPLIANT −20 · HIGH+NEEDS_REVIEW −10 · HIGH+ACCEPTED −5 ·
  MEDIUM+NON_COMPLIANT −10 · MEDIUM+NEEDS_REVIEW −5 · MEDIUM+ACCEPTED −2 ·
  LOW −1. Floor: 0.
  Bands: 80–100 audit-ready · 50–79 remediation required · 0–49 critical.</p>
  <p><strong>Broad CIDR threshold:</strong> /8 or wider (configurable in rules_config.json).</p>
  <p><strong>Sensitive ports:</strong>
  5432 · 3306 · 1521 · 27017 · 6379 · 9200 · 1433 · 5984 (configurable).</p>
  <p><strong>Privacy:</strong> Run with <code>--redact-ips</code> to replace CIDR strings
  with <code>&lt;redacted-cidr&gt;</code> in all output.</p>
</div>

</body>
</html>"""

    Path(output_path).write_text(html, encoding="utf-8")
    return output_path
