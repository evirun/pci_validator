"""
Grapher — produces a Graphviz DOT file and an ASCII fallback
showing CDE vs non-CDE boundaries and violation edges.
"""
from __future__ import annotations
from .validator import Violation, Severity, ViolationStatus


def generate_dot(
    security_groups: list[dict],
    violations: list[Violation],
    output_path: str = "network_diagram.dot",
) -> str:
    """
    Writes a Graphviz DOT file. Render with:
        dot -Tpng network_diagram.dot -o network_diagram.png
    or open in https://dreampuf.github.io/GraphvizOnline/
    """
    cde_nodes    = [sg for sg in security_groups if sg["environment"] == "CDE"]
    noncde_nodes = [sg for sg in security_groups if sg["environment"] != "CDE"]

    def node_id(svc: str) -> str:
        return svc.replace("-", "_").replace(".", "_")

    lines = [
        'digraph test_network {',
        '  graph [rankdir=LR fontname="Helvetica" splines=ortho nodesep=0.6];',
        '  node  [shape=box style="rounded,filled" fontname="Helvetica" fontsize=11];',
        '  edge  [fontname="Helvetica" fontsize=9];',
        '',
        '  subgraph cluster_cde {',
        '    label="CDE (Cardholder Data Environment)";',
        '    style=filled; fillcolor="#f3e8ff"; color="#7c3aed"; penwidth=2;',
    ]
    for sg in cde_nodes:
        nid = node_id(sg["service"])
        lines.append(f'    {nid} [label="{sg["service"]}" fillcolor="#ede9fe" color="#7c3aed"];')
    lines += ['  }', '']

    lines += [
        '  subgraph cluster_noncde {',
        '    label="non-CDE";',
        '    style=filled; fillcolor="#f0fdf4"; color="#16a34a"; penwidth=2;',
    ]
    for sg in noncde_nodes:
        nid = node_id(sg["service"])
        lines.append(f'    {nid} [label="{sg["service"]}" fillcolor="#dcfce7" color="#16a34a"];')
    lines += ['  }', '']

    # Edges — violations only (to keep the diagram readable)
    added = set()
    for v in violations:
        src = node_id(v.source_service)
        dst = node_id(v.destination_service)
        key = (src, dst)
        if key in added:
            continue
        added.add(key)

        if v.status == ViolationStatus.ACCEPTED_RISK:
            color, style, label = "#d97706", "dashed", f"{v.violation_id}\\n(accepted)"
        elif v.severity == Severity.HIGH:
            color, style, label = "#dc2626", "bold",   f"{v.violation_id}\\nHIGH"
        else:
            color, style, label = "#f59e0b", "dashed", f"{v.violation_id}\\nMEDIUM"

        # Only draw edge if both nodes exist in our SG list (skip INTERNET etc.)
        known = {node_id(sg["service"]) for sg in security_groups}
        if src not in known or dst not in known:
            continue

        lines.append(
            f'  {src} -> {dst} [label="{label}" color="{color}" '
            f'style="{style}" fontcolor="{color}" penwidth=2];'
        )

    lines += ['}', '']
    dot_content = "\n".join(lines)
    with open(output_path, "w") as f:
        f.write(dot_content)
    return output_path


def generate_ascii(
    security_groups: list[dict],
    violations: list[Violation],
) -> str:
    """Minimal ASCII network diagram for terminals without Graphviz."""
    cde     = [sg["service"] for sg in security_groups if sg["environment"] == "CDE"]
    noncde  = [sg["service"] for sg in security_groups if sg["environment"] != "CDE"]
    # Violation pairs (non-accepted)
    viol_pairs = [
        (v.source_service, v.destination_service, v.severity.value)
        for v in violations if v.status == ViolationStatus.NON_COMPLIANT
    ]

    width = 72
    sep = "+" + "-" * (width - 2) + "+"

    def center(text: str) -> str:
        return f"| {text.center(width - 4)} |"

    def service_line(svc: str) -> str:
        return f"|   [ {svc} ]" + " " * (width - 7 - len(svc)) + "|"

    lines = [
        sep, center("TEST — PCI DSS NETWORK SEGMENTATION MAP"), sep,
        center(""), center("╔══════════════════════════════════╗"),
        center("║  CDE (Cardholder Data Environment) ║"),
        center("╠══════════════════════════════════╣"),
    ]
    for s in cde:
        lines.append(center(f"  ◈ {s}"))
    lines += [
        center("╚══════════════════════════════════╝"),
        center(""),
        center("Violation flows (NON_COMPLIANT):"),
        center(""),
    ]
    for src, dst, sev in viol_pairs:
        arrow = "══►" if sev == "HIGH" else "--►"
        lines.append(center(f"  {src}  {arrow}  {dst}  [{sev}]"))

    lines += [
        center(""),
        center("╔══════════════════════════════════╗"),
        center("║          non-CDE                 ║"),
        center("╠══════════════════════════════════╣"),
    ]
    for s in noncde:
        lines.append(center(f"  ○ {s}"))
    lines += [center("╚══════════════════════════════════╝"), sep]
    return "\n".join(lines)
