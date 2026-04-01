# PCI DSS Segmentation Validator

Programmatic validation of PCI DSS v4.0 Requirement 1 network segmentation
for TEST payment infrastructure.

Ingests AWS Security Group configs, detects **direct and indirect** violations,
classifies findings into three states (`NON_COMPLIANT` / `NEEDS_REVIEW` / `ACCEPTED_RISK`),
and produces a QSA-ready HTML report with dual mapping to PCI DSS v4.0
sub-requirements and ISO 27001 Annex A.13 controls.

## Features

| Feature | Detail |
|---|---|
| **Seven detection rules** (RULE-A → RULE-G) | Covers inbound, outbound, and **transitive** (indirect) access paths |
| **Config-driven rule engine** | Add or modify rules in `data/rules_config.json` — no Python changes needed |
| **Three violation states** | `NON_COMPLIANT` · `NEEDS_REVIEW` (human judgment required) · `ACCEPTED_RISK` |
| **Indirect path detection** | BFS graph traversal catches multi-hop non-CDE→CDE paths |
| **Justification allowlisting** | Documented accepted risks reflected in score and report |
| **IP redaction mode** | `--redact-ips` replaces all CIDR strings in output |
| **Input schema validation** | Catches missing fields, duplicate IDs, invalid environments before analysis |
| **Prioritised recommendations** | Auto-generated, ordered by impact |
| **HTML report** | Self-contained, no external dependencies, QSA-ready |
| **Rich CLI** | Falls back to plain text if Rich is not installed |
| **CI gate** | `--fail-on-high` exits with code 1 on HIGH violations |
| **pytest test suite** | 30+ unit tests covering every rule, edge cases, and end-to-end |

---

## Setup

**Requirements:** Python ≥ 3.9

```bash
# Install dependencies
pip install rich          # optional — graceful fallback to plain text

# Run tests
pip install pytest
pytest tests/ -v

# Run with sample data
python main.py --html report.html
```

---

## Project layout

```
pci-validator/
├── main.py                         # CLI entrypoint
├── pci_validator/
│   ├── __init__.py                 # Package exports
│   ├── validator.py                # RuleEngine, GraphBuilder, TransitiveAnalyser,
│   │                               #   PCISegmentationValidator, input validation
│   ├── loaders.py                  # JSON file parsers (graceful error handling)
│   └── reporter.py                 # Rich CLI summary + HTML report
├── data/
│   ├── security_groups.json        # 17 AWS Security Groups (CDE + non-CDE)
│   ├── justifications.json         # Accepted-risk register (3 entries)
│   └── rules_config.json           # Config-driven rule definitions (7 rules)
├── tests/
│   └── test_validator.py           # pytest unit tests (30+ cases)
├── README.md
└── DESIGN_DECISIONS.md
```

---

## Usage

```bash
# Full run: Rich CLI + HTML report
python main.py --html report.html

# Privacy-safe output (CIDRs redacted)
python main.py --redact-ips --html redacted_report.html

# Custom input files
python main.py \
  --sg  path/to/security_groups.json \
  --jtf path/to/justifications.json \
  --rules path/to/rules_config.json \
  --html out.html

# CI gate — exit 1 if HIGH NON_COMPLIANT violations exist
python main.py --fail-on-high

# Score-only mode (CI dashboard integration)
python main.py --score-only --fail-on-high

# Debug logging
python main.py --verbose
```

---

## Sample output

```
╭─ PCI DSS v4.0 Req 1 — Segmentation Validation Report ─────────────────────────╮
│ SEGMENTATION VIOLATIONS DETECTED                                                │
│                                                                                 │
│ Segmentation score   0/100  (critical — at risk of full scope expansion)        │
│ Services analysed    17  (CDE: 8 · non-CDE: 9)                                 │
│                                                                                 │
│ HIGH 7   MEDIUM 3   LOW 0   NEEDS REVIEW 4   ACCEPTED RISK 3                   │
╰─────────────────────────────────────────────────────────────────────────────────╯

Violations
 ID        Rule    Severity  Status          Source                  Destination                Port
 VIO-0001  RULE-A  HIGH      NON_COMPLIANT   INTERNET                pci-bastion-host (CDE)     22
 VIO-0003  RULE-B  HIGH      NON_COMPLIANT   analytics-dashboard     payment-transactions-db    5432
 VIO-0004  RULE-B  HIGH      NON_COMPLIANT   data-warehouse          payment-transactions-db    5432
 VIO-0010  RULE-G  MEDIUM    NEEDS_REVIEW    analytics-dashboard     payment-api                443
                                              via: analytics-dashboard → api-gateway → payment-api
 ...

Recommendations
  1. [CRITICAL] 7 HIGH non-compliant violation(s). Resolve before QSA assessment.
  2. [ARCHITECTURE] 3 non-CDE services have direct DB port access to payment-transactions-db.
     Introduce a CDE-side data API returning only masked/aggregated data.
  3. [TRANSITIVE PATHS] 2 indirect access path(s) require human review.
  ...
```

---

## Detection rules

| Rule | Severity | Default status | Can be justified? | Trigger |
|---|---|---|---|---|
| RULE-A | HIGH | NON_COMPLIANT | No | Admin port (22/3389) on CDE host reachable from broad source |
| RULE-B | HIGH | NON_COMPLIANT | No | Non-CDE → CDE on sensitive DB/cache port |
| RULE-C | MEDIUM | NEEDS_REVIEW | Yes | CDE service accepts broad CIDR inbound (non-admin) |
| RULE-D | MEDIUM | NON_COMPLIANT | Yes | Cross-boundary flow with no justification on file |
| RULE-E | HIGH | NON_COMPLIANT | No | CDE outbound on sensitive port to broad CIDR |
| RULE-F | HIGH | NON_COMPLIANT | No | CDE outbound on sensitive port to non-CDE service |
| RULE-G | MEDIUM | NEEDS_REVIEW | Yes | Indirect (transitive) non-CDE→CDE access path (BFS) |

**Sensitive ports (configurable in rules_config.json):**
5432 · 3306 · 1521 · 27017 · 6379 · 9200 · 1433 · 5984

---

## Violation statuses

| Status | Meaning | Score penalty |
|---|---|---|
| `NON_COMPLIANT` | Clear violation; no justification possible | HIGH −20, MEDIUM −10 |
| `NEEDS_REVIEW` | Ambiguous; requires human judgment before QSA assessment | HIGH −10, MEDIUM −5 |
| `ACCEPTED_RISK` | Matching justification entry found; reduced penalty | HIGH −5, MEDIUM −2 |

Score bands: **80–100** audit-ready · **50–79** remediation required · **0–49** critical

---

## Adding accepted risks

Edit `data/justifications.json`:

```json
{
  "justifications": [
    {
      "id": "JTF-004",
      "source_service": "my-service",
      "destination_service": "cde-service",
      "port": 443,
      "protocol": "tcp",
      "business_justification": "Regulatory audit trail requirement.",
      "compensating_controls": ["TLS 1.3 mTLS", "Push-only flow", "SOC 2 Type II"],
      "approved_by": "CISO",
      "approval_date": "2025-04-01",
      "review_date": "2026-04-01",
      "pci_dss_reference": "PCI DSS v4.0 Req 1.3.2",
      "iso27001_reference": "ISO 27001 A.13.1.3"
    }
  ]
}
```

Violations matching `(source_service, destination_service, port)` are downgraded
to `ACCEPTED_RISK`. RULE-A and RULE-B violations are **never** downgraded — they
require architectural remediation.

---

## Adding new rules

Edit `data/rules_config.json` — add an entry to the `rules` array:

```json
{
  "id": "RULE-H",
  "name": "CDE service missing pci-inscope tag",
  "enabled": true,
  "direction": "inbound",
  "applies_to_env": "CDE",
  "trigger": "custom_trigger_name",
  "severity": "LOW",
  "default_status": "NON_COMPLIANT",
  "can_be_justified": true,
  "pci_req": "PCI DSS v4.0 Req 12.5.1 — maintain an inventory of in-scope systems",
  "iso27001_ref": "ISO 27001 A.8.1.1 — inventory of assets",
  "description_template": "CDE service '{dst}' is missing the 'pci-inscope' asset tag.",
  "remediation_template": "Tag '{dst}' with 'pci-inscope' in the asset inventory."
}
```

Then implement the corresponding `trigger` check in `validator.py`'s
`_check_inbound` or `_check_outbound` method.

---

## Known limitations

- **Static analysis only** — evaluates rules as configured, not observed traffic.
- **No TLS verification** — cannot confirm TLS is enforced end-to-end on port 443 rules.
- **AWS Security Groups only** — Kubernetes NetworkPolicies, GCP Firewall Rules,
  and Azure NSGs are not yet supported.
- **Environment tags are authoritative** — if a service is incorrectly tagged,
  the tool's output will be incorrect.
- **BFS hop limit** — transitive analysis is capped at 3 hops by default to
  avoid speculative findings on large graphs.
